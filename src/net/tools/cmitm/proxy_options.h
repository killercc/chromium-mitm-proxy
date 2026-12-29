// Copyright 2026 Chromium MITM Proxy authors. All rights reserved.

#ifndef NET_TOOLS_CMITM_PROXY_OPTIONS_H_
#define NET_TOOLS_CMITM_PROXY_OPTIONS_H_

#include <memory>
#include <string>

#include "net/tools/cmitm/fingerprint.h"
#include "net/traffic_annotation/network_traffic_annotation.h"

namespace net {
class HttpResponseHeaders;
class URLRequest;
class NetLog;
class URLRequestContext;

const HttpResponseHeaders* ClientResponseHeaders(const URLRequest& request);

struct ProxyOptions {
  ProxyOptions();
  ~ProxyOptions();
  std::string addr = "127.0.0.1";
  int port = 8080;
  std::string user;
  std::string pass;
  std::string ca_cert;
  std::string ca_key;
  std::string upstream_proxy;
  FingerprintOptions fingerprint;
  int max_connections = 2048;
  int max_upstreams = 32;
  int upload_budget_mib = 64;
  int stats_interval = 60;
  int header_timeout = 15;
  int handshake_timeout = 10;
  int idle_timeout = 30;
  int request_timeout = 120;
  bool insecure = false;
  std::string net_log_file;
  std::string ssl_key_log_file;
  std::string host_resolver_rules;

  std::unique_ptr<URLRequestContext> BuildContext(
      const std::string& upstream,
      NetLog* net_log,
      const NetworkTrafficAnnotationTag& annotation) const;
};

}  // namespace net
#endif  // NET_TOOLS_CMITM_PROXY_OPTIONS_H_
