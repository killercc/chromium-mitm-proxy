// Copyright 2024 chromium_proxy_exit authors. All rights reserved.
// Based on naiveproxy by klzgrad.
// Use of this source code is governed by a BSD-style license.
//
// MITM HTTP proxy with Chrome TLS fingerprint.
// Supports standard proxy protocol: works with curl -x, requests proxies={}, etc.

#include <cstdlib>
#include <iostream>
#include <memory>
#include <string>

#include "base/at_exit.h"
#include "base/command_line.h"
#include "base/feature_list.h"
#include "base/files/file_path.h"
#include "base/json/json_file_value_serializer.h"
#include "base/logging.h"
#include "base/logging/logging_settings.h"
#include "base/process/memory.h"
#include "base/run_loop.h"
#include "base/strings/string_number_conversions.h"
#include "base/task/single_thread_task_executor.h"
#include "base/task/thread_pool/thread_pool_instance.h"
#include "base/values.h"
#include "net/cert/cert_verifier.h"
#include "net/cert_net/cert_net_fetcher_url_request.h"
#include "net/http/http_network_session.h"
#include "net/log/file_net_log_observer.h"
#include "net/log/net_log.h"
#include "net/proxy_resolution/configured_proxy_resolution_service.h"
#include "net/proxy_resolution/proxy_config_service_fixed.h"
#include "net/proxy_resolution/proxy_config_with_annotation.h"
#include "net/socket/client_socket_pool.h"
#include "net/socket/client_socket_pool_manager.h"
#include "net/socket/ssl_client_socket.h"
#include "net/socket/tcp_server_socket.h"
#include "net/ssl/ssl_key_logger_impl.h"
#include "net/tools/proxy_exit/mitm_proxy.h"
#include "net/traffic_annotation/network_traffic_annotation.h"
#include "net/url_request/url_request_context.h"
#include "net/url_request/url_request_context_builder.h"

#if PA_BUILDFLAG(USE_PARTITION_ALLOC)
#include "base/allocator/allocator_check.h"
#include "base/allocator/partition_alloc_support.h"
#include "base/allocator/partition_allocator/src/partition_alloc/shim/allocator_shim.h"
#endif

namespace {

constexpr int kListenBackLog = 512;
constexpr net::NetworkTrafficAnnotationTag kTrafficAnnotation =
    net::DefineNetworkTrafficAnnotation("proxy_exit", "");

struct Config {
  std::string addr = "0.0.0.0";
  int port = 8080;
  std::string user;
  std::string pass;
  std::string ca_cert = "ca.crt";
  std::string ca_key = "ca.key";
  std::string upstream_proxy;
  int max_connections = 2048;
  bool insecure = false;
  std::string net_log_file;
  std::string ssl_key_log_file;
  std::string host_resolver_rules;
};

std::unique_ptr<net::URLRequestContext> BuildContext(
    const Config& config, net::NetLog* net_log) {
  net::URLRequestContextBuilder builder;
  builder.DisableHttpCache();
  builder.set_net_log(net_log);
  builder.SetSpdyAndQuicEnabled(true, true);

  net::HttpNetworkSessionParams params;
  params.enable_http2 = true;
  params.enable_quic = true;
  params.spdy_session_max_recv_window_size = 15 * 1024 * 1024;
  params.http2_settings[spdy::SETTINGS_HEADER_TABLE_SIZE] = 65536;
  params.http2_settings[spdy::SETTINGS_INITIAL_WINDOW_SIZE] = 6 * 1024 * 1024;
  params.http2_settings[spdy::SETTINGS_MAX_CONCURRENT_STREAMS] = 1000;
  params.http2_settings[spdy::SETTINGS_MAX_HEADER_LIST_SIZE] = 262144;
  params.enable_http2_settings_grease = true;
  params.ignore_certificate_errors = config.insecure;
  builder.set_http_network_session_params(params);

  if (!config.upstream_proxy.empty()) {
    net::ProxyConfig pc;
    pc.proxy_rules().type = net::ProxyConfig::ProxyRules::Type::PROXY_LIST;
    pc.proxy_rules().ParseFromString(config.upstream_proxy);
    auto svc = net::ConfiguredProxyResolutionService::CreateWithoutProxyResolver(
        std::make_unique<net::ProxyConfigServiceFixed>(
            net::ProxyConfigWithAnnotation(pc, kTrafficAnnotation)),
        nullptr, net_log);
    svc->ForceReloadProxyConfig();
    builder.set_proxy_resolution_service(std::move(svc));
  } else {
    auto svc = net::ConfiguredProxyResolutionService::CreateWithoutProxyResolver(
        std::make_unique<net::ProxyConfigServiceFixed>(
            net::ProxyConfigWithAnnotation::CreateDirect()),
        nullptr, net_log);
    builder.set_proxy_resolution_service(std::move(svc));
  }

  if (!config.host_resolver_rules.empty())
    builder.set_host_mapping_rules(config.host_resolver_rules);

  auto fetcher = base::MakeRefCounted<net::CertNetFetcherURLRequest>();
  builder.SetCertVerifier(net::CertVerifier::CreateDefault(std::move(fetcher)));
  return builder.Build();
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

  base::SingleThreadTaskExecutor io(base::MessagePumpType::IO);
  base::ThreadPoolInstance::CreateAndStartWithDefaultParams("proxy_exit");

#if PA_BUILDFLAG(USE_PARTITION_ALLOC)
  base::allocator::PartitionAllocSupport::Get()->ReconfigureAfterTaskRunnerInit(
      "");
#endif

  const auto& proc = *base::CommandLine::ForCurrentProcess();

  if (proc.HasSwitch("h") || proc.HasSwitch("help")) {
    std::cout <<
        "Usage: proxy_exit [OPTIONS | config.json]\n\n"
        "MITM HTTP proxy with Chrome TLS/HTTP2 fingerprint.\n"
        "Standard proxy protocol - works with curl -x, requests proxies, etc.\n\n"
        "Options:\n"
        "  --listen=ADDR:PORT    Listen address (default: 0.0.0.0:8080)\n"
        "  --user=USER           Proxy auth username\n"
        "  --pass=PASS           Proxy auth password\n"
        "  --ca-cert=PATH        CA certificate file (default: ca.crt)\n"
        "  --ca-key=PATH         CA key file (default: ca.key)\n"
        "  --upstream=URL        Upstream proxy\n"
        "  --max-connections=N   Max connections (default: 2048)\n"
        "  --insecure            Skip target certificate verification\n\n"
        "First run generates ca.crt/ca.key. Trust ca.crt on clients:\n"
        "  curl: --cacert ca.crt  OR  export CURL_CA_BUNDLE=ca.crt\n"
        "  python: export REQUESTS_CA_BUNDLE=ca.crt\n"
        "  system: sudo cp ca.crt /usr/local/share/ca-certificates/ && sudo update-ca-certificates\n"
        << std::endl;
    return 0;
  }

  Config config;
  const auto& args = proc.GetArgs();
  if (!args.empty()) {
    base::FilePath config_path(args[0]);
    JSONFileValueDeserializer reader(config_path);
    int ec; std::string em;
    auto val = reader.Deserialize(&ec, &em);
    if (!val) { std::cerr << em << std::endl; return 1; }
    if (auto* d = val->GetIfDict()) {
      if (auto* s = d->FindString("listen")) {
        auto c = s->rfind(':');
        if (c != std::string::npos) {
          config.addr = s->substr(0, c);
          base::StringToInt(s->substr(c+1), &config.port);
        }
      }
      if (auto* s = d->FindString("user")) config.user = *s;
      if (auto* s = d->FindString("pass")) config.pass = *s;
      if (auto* s = d->FindString("ca-cert")) config.ca_cert = *s;
      if (auto* s = d->FindString("ca-key")) config.ca_key = *s;
      if (auto* s = d->FindString("upstream")) config.upstream_proxy = *s;
      if (auto v = d->FindBool("insecure")) config.insecure = *v;
      if (auto v = d->FindInt("max-connections")) config.max_connections = *v;
    }
  } else {
    if (proc.HasSwitch("listen")) {
      auto v = proc.GetSwitchValueASCII("listen");
      auto c = v.rfind(':');
      if (c != std::string::npos) {
        config.addr = v.substr(0, c);
        base::StringToInt(v.substr(c+1), &config.port);
      }
    }
    if (proc.HasSwitch("user")) config.user = proc.GetSwitchValueASCII("user");
    if (proc.HasSwitch("pass")) config.pass = proc.GetSwitchValueASCII("pass");
    if (proc.HasSwitch("ca-cert")) config.ca_cert = proc.GetSwitchValueASCII("ca-cert");
    if (proc.HasSwitch("ca-key")) config.ca_key = proc.GetSwitchValueASCII("ca-key");
    if (proc.HasSwitch("upstream")) config.upstream_proxy = proc.GetSwitchValueASCII("upstream");
    if (proc.HasSwitch("insecure")) config.insecure = true;
    if (proc.HasSwitch("max-connections"))
      base::StringToInt(proc.GetSwitchValueASCII("max-connections"), &config.max_connections);
    if (proc.HasSwitch("net-log")) config.net_log_file = proc.GetSwitchValueASCII("net-log");
    if (proc.HasSwitch("ssl-key-log-file"))
      config.ssl_key_log_file = proc.GetSwitchValueASCII("ssl-key-log-file");
    if (proc.HasSwitch("host-resolver-rules"))
      config.host_resolver_rules = proc.GetSwitchValueASCII("host-resolver-rules");
  }

  logging::LoggingSettings ls;
  ls.logging_dest = logging::LOG_TO_SYSTEM_DEBUG_LOG | logging::LOG_TO_STDERR;
  CHECK(logging::InitLogging(ls));

  if (!config.ssl_key_log_file.empty())
    net::SSLClientSocket::SetSSLKeyLogger(
        std::make_unique<net::SSLKeyLoggerImpl>(
            base::FilePath::FromUTF8Unsafe(config.ssl_key_log_file)));

  net::ClientSocketPoolManager::set_max_sockets_per_proxy_chain(
      net::HttpNetworkSession::SocketPoolType::kNormal, config.max_connections);
  net::ClientSocketPool::set_used_idle_socket_timeout(base::Seconds(60));

  net::NetLog* net_log = net::NetLog::Get();
  std::unique_ptr<net::FileNetLogObserver> log_obs;
  if (!config.net_log_file.empty()) {
    log_obs = net::FileNetLogObserver::CreateUnbounded(
        base::FilePath::FromUTF8Unsafe(config.net_log_file),
        net::NetLogCaptureMode::kDefault, nullptr);
    log_obs->StartObserving(net_log);
  }

  auto context = BuildContext(config, net_log);

  auto sock = std::make_unique<net::TCPServerSocket>(net_log, net::NetLogSource());
  int rv = sock->ListenWithAddressAndPort(config.addr, config.port, kListenBackLog);
  if (rv != net::OK) {
    LOG(ERROR) << "Listen failed: " << net::ErrorToShortString(rv);
    return 1;
  }

  auto proxy = std::make_unique<net::MitmProxy>(
      std::move(sock), config.user, config.pass,
      config.ca_cert, config.ca_key, config.insecure,
      context.get(), net_log, kTrafficAnnotation);

  LOG(INFO) << "Listening on " << config.addr << ":" << config.port;
  LOG(INFO) << "MITM cert: " << config.ca_cert;
  LOG(INFO) << "Usage: curl --cacert ca.crt -x http://127.0.0.1:"
            << config.port << " https://example.com";

  base::RunLoop().Run();
  return 0;
}
