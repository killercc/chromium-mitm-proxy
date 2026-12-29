// Copyright 2024 Chromium MITM Proxy authors. All rights reserved.
// See NOTICE for upstream attribution.
// Use of this source code is governed by a BSD-style license.
//
// MITM HTTP proxy with Chrome TLS fingerprint.
// Supports standard proxy protocol: works with curl -x, requests proxies={},
// etc.

#include <algorithm>
#include <iostream>
#include <memory>
#include <string>

#include "base/at_exit.h"
#include "base/check.h"
#include "base/command_line.h"
#include "base/feature_list.h"
#include "base/files/file_path.h"
#include "base/i18n/icu_util.h"
#include "base/json/json_file_value_serializer.h"
#include "base/logging.h"
#include "base/logging/logging_settings.h"
#include "base/process/memory.h"
#include "base/run_loop.h"
#include "base/strings/string_number_conversions.h"
#include "base/task/single_thread_task_executor.h"
#include "base/task/thread_pool/thread_pool_instance.h"
#include "base/values.h"
#include "net/base/url_util.h"
#include "net/http/http_network_session.h"
#include "net/log/file_net_log_observer.h"
#include "net/log/net_log.h"
#include "net/socket/client_socket_pool.h"
#include "net/socket/client_socket_pool_manager.h"
#include "net/socket/ssl_client_socket.h"
#include "net/socket/tcp_server_socket.h"
#include "net/ssl/ssl_key_logger_impl.h"
#include "net/tools/cmitm/mitm_proxy.h"
#include "net/tools/cmitm/proxy_options.h"
#include "net/traffic_annotation/network_traffic_annotation.h"
#include "net/url_request/url_request_context.h"

#if PA_BUILDFLAG(USE_PARTITION_ALLOC)
#include "base/allocator/allocator_check.h"
#include "base/allocator/partition_alloc_support.h"
#include "base/allocator/partition_allocator/src/partition_alloc/shim/allocator_shim.h"
#endif

namespace {

constexpr int kListenBackLog = 512;
constexpr net::NetworkTrafficAnnotationTag kTrafficAnnotation =
    net::DefineNetworkTrafficAnnotation("cmitm", "");

bool SetOption(net::ProxyOptions& config,
               std::string_view key,
               const base::Value& value,
               bool from_cli) {
  if (key == "ja3" || key == "h2")
    return config.fingerprint.Set(key, value, from_cli);
  if (key == "insecure") {
    if (from_cli && value.GetString().empty())
      config.insecure = true;
    else if (value.is_bool())
      config.insecure = value.GetBool();
    else
      return false;
    return true;
  }
  auto number = [&](int& out, int minimum) {
    if (value.is_int())
      out = value.GetInt();
    else if (!from_cli || !base::StringToInt(value.GetString(), &out))
      return false;
    return out >= minimum;
  };
  if (key == "max-connections")
    return number(config.max_connections, 1);
  if (key == "stats-interval")
    return number(config.stats_interval, 0);
  if (key == "header-timeout")
    return number(config.header_timeout, 1);
  if (key == "handshake-timeout")
    return number(config.handshake_timeout, 1);
  if (key == "idle-timeout")
    return number(config.idle_timeout, 1);
  if (key == "request-timeout")
    return number(config.request_timeout, 1);
  if (key == "upload-budget-mib")
    return number(config.upload_budget_mib, 1);
  if (key == "max-upstreams")
    return number(config.max_upstreams, 0);

  if (!value.is_string())
    return false;
  const std::string& v = value.GetString();
  if (key == "listen")
    return net::ParseHostAndPort(v, &config.addr, &config.port) &&
           config.port > 0;
  if (key == "user")
    config.user = v;
  else if (key == "pass")
    config.pass = v;
  else if (key == "ca-cert" && !v.empty())
    config.ca_cert = v;
  else if (key == "ca-key" && !v.empty())
    config.ca_key = v;
  else if (key == "upstream")
    config.upstream_proxy = v;
  else if (key == "net-log")
    config.net_log_file = v;
  else if (key == "ssl-key-log-file")
    config.ssl_key_log_file = v;
  else if (key == "host-resolver-rules")
    config.host_resolver_rules = v;
  else
    return false;
  return true;
}

bool ReadOptions(const base::CommandLine& proc, net::ProxyOptions& config) {
  const auto args = proc.GetArgs();
  if (args.size() > 1)
    return false;
  if (!args.empty()) {
    JSONFileValueDeserializer reader{base::FilePath(args.front())};
    int error;
    std::string message;
    auto val = reader.Deserialize(&error, &message);
    if (!val || !val->is_dict())
      return false;
    for (auto [key, value] : val->GetDict()) {
      if (!SetOption(config, key, value, false)) {
        std::cerr << "Invalid config field: " << key << std::endl;
        return false;
      }
    }
  }
  // Command-line options explicitly override JSON values.
  for (const auto& [key, value] : proc.GetSwitches()) {
    if (!SetOption(config, key, base::Value(value), true)) {
      std::cerr << "Invalid option: --" << key << std::endl;
      return false;
    }
  }
  return true;
}

}  // namespace

int main(int argc, char* argv[]) {
  base::EnableTerminationOnOutOfMemory();
  base::CommandLine::Init(argc, argv);
  base::EnableTerminationOnHeapCorruption();
  base::AtExitManager exit_manager;

#if PA_BUILDFLAG(USE_PARTITION_ALLOC)
  base::allocator::PartitionAllocSupport::Get()->ReconfigureEarlyish("");
  CHECK(base::allocator::IsAllocatorInitialized());
#endif

  base::FeatureList::InitInstance(
      "PartitionConnectionsByNetworkIsolationKey,AlpsForHttp2,"
      "UseNewAlpsCodepointHttp2,AlpsParsing,AlpsClientHintParsing,"
      "EnableTLS13EarlyData,HappyEyeballsV3",
      std::string());

#if PA_BUILDFLAG(USE_PARTITION_ALLOC)
  base::allocator::PartitionAllocSupport::Get()
      ->ReconfigureAfterFeatureListInit("");
#endif

  CHECK(base::i18n::InitializeICU());
  base::SingleThreadTaskExecutor io(base::MessagePumpType::IO);
  base::ThreadPoolInstance::CreateAndStartWithDefaultParams("cmitm");

#if PA_BUILDFLAG(USE_PARTITION_ALLOC)
  base::allocator::PartitionAllocSupport::Get()->ReconfigureAfterTaskRunnerInit(
      "");
#endif

  const auto& proc = *base::CommandLine::ForCurrentProcess();

  if (proc.HasSwitch("h") || proc.HasSwitch("help")) {
    std::cout
        << "Usage: cmitm [config.json] [OPTIONS]\n\n"
           "HTTP/HTTPS proxy using the Chromium network stack.\n"
           "Standard proxy protocol - works with curl -x, requests proxies, "
           "etc.\n\n"
           "Options:\n"
           "  --listen=ADDR:PORT    Listen address (default: 127.0.0.1:8080)\n"
           "  --user=USER           Proxy auth username\n"
           "  --pass=PASS           Proxy auth password\n"
           "  --ca-cert=PATH        PEM server certificate chain\n"
           "  --ca-key=PATH         Matching PEM private key\n"
           "  --upstream=URL        Upstream proxy\n"
           "  --ja3=JSON            TLS groups, prefer-aes-256, tls13-only\n"
           "  --h2=JSON             HTTP/2 SETTINGS, windows, priorities\n"
           "                        Use default to reset either object\n"
           "  --max-connections=N   Max connections (default: 2048)\n"
           "  --max-upstreams=N     Cached dynamic upstreams (32, 0 disables)\n"
           "  --upload-budget-mib=N Aggregate upload buffer limit (64 MiB)\n"
           "  --stats-interval=N    Log statistics every N seconds (60, 0 "
           "disables)\n"
           "  --header-timeout=N    Request headers in seconds (15)\n"
           "  --handshake-timeout=N TLS handshake in seconds (10)\n"
           "  --idle-timeout=N      No I/O progress in seconds (30)\n"
           "  --request-timeout=N   Upload and response in seconds (120)\n"
           "  --insecure            Skip target certificate verification\n\n"
           "  --host-resolver-rules=RULES  Chromium host mapping rules\n"
           "  --net-log=PATH        Diagnostic network log (sensitive)\n"
           "  --ssl-key-log-file=P  TLS key log (sensitive)\n\n"
           "Supply both PEM paths or leave both out. Without paths, the proxy\n"
           "uses ca.crt and ca.key if present, otherwise a temporary "
           "in-memory\n"
           "server certificate. It does not issue certificates per hostname.\n"
        << std::endl;
    return 0;
  }

  net::ProxyOptions config;
  if (!ReadOptions(proc, config)) {
    std::cerr << "Invalid configuration. Run cmitm --help." << std::endl;
    return 1;
  }

  logging::LoggingSettings ls;
  ls.logging_dest = logging::LOG_TO_SYSTEM_DEBUG_LOG | logging::LOG_TO_STDERR;
  CHECK(logging::InitLogging(ls));

  if (!config.ssl_key_log_file.empty())
    net::SSLClientSocket::SetSSLKeyLogger(
        std::make_unique<net::SSLKeyLoggerImpl>(
            base::FilePath::FromUTF8Unsafe(config.ssl_key_log_file)));

  // Chromium constrains the outbound pool independently of our inbound limit.
  net::ClientSocketPoolManager::set_max_sockets_per_proxy_chain(
      net::HttpNetworkSession::SocketPoolType::kNormal,
      std::clamp(config.max_connections, 6, 256));
  net::ClientSocketPool::set_used_idle_socket_timeout(base::Seconds(60));

  net::NetLog* net_log = net::NetLog::Get();
  std::unique_ptr<net::FileNetLogObserver> log_obs;
  if (!config.net_log_file.empty()) {
    log_obs = net::FileNetLogObserver::CreateUnbounded(
        base::FilePath::FromUTF8Unsafe(config.net_log_file),
        net::NetLogCaptureMode::kDefault, nullptr);
    log_obs->StartObserving(net_log);
  }

  auto context =
      config.BuildContext(config.upstream_proxy, net_log, kTrafficAnnotation);
  if (!context) {
    LOG(ERROR) << "Invalid or unsupported upstream proxy";
    return 1;
  }

  auto sock =
      std::make_unique<net::TCPServerSocket>(net_log, net::NetLogSource());
  int rv =
      sock->ListenWithAddressAndPort(config.addr, config.port, kListenBackLog);
  if (rv != net::OK) {
    LOG(ERROR) << "Listen failed: " << net::ErrorToShortString(rv);
    return 1;
  }

  auto proxy = std::make_unique<net::MitmProxy>(
      std::move(sock), config, context.get(), net_log, kTrafficAnnotation);

  if (!proxy->Start())
    return 1;
  LOG(INFO) << "Listening on " << config.addr << ":" << config.port;
  base::RunLoop().Run();
  return 0;
}
