// Copyright 2026 Chromium MITM Proxy authors. All rights reserved.

#include "net/tools/proxy_exit/proxy_options.h"

#include "base/strings/escape.h"
#include "base/strings/string_util.h"
#include "base/strings/utf_string_conversions.h"
#include "net/base/auth.h"
#include "net/base/net_errors.h"
#include "net/base/network_delegate_impl.h"
#include "net/base/proxy_string_util.h"
#include "net/cookies/cookie_store.h"
#include "net/http/http_auth.h"
#include "net/http/http_auth_cache.h"
#include "net/http/http_network_session.h"
#include "net/http/http_response_headers.h"
#include "net/http/http_transaction_factory.h"
#include "net/proxy_resolution/configured_proxy_resolution_service.h"
#include "net/proxy_resolution/proxy_config.h"
#include "net/proxy_resolution/proxy_config_service_fixed.h"
#include "net/proxy_resolution/proxy_config_with_annotation.h"
#include "net/url_request/url_request.h"
#include "net/url_request/url_request_context.h"
#include "net/url_request/url_request_context_builder.h"
#include "url/gurl.h"
#include "url/scheme_host_port.h"

namespace net {

namespace {

const char kRedirectHeadersKey = 0;

struct RedirectHeaders : base::SupportsUserData::Data {
  explicit RedirectHeaders(const HttpResponseHeaders* original)
      : headers(original) {}
  scoped_refptr<const HttpResponseHeaders> headers;
};

class ProxyNetworkDelegate : public NetworkDelegateImpl {
  int OnHeadersReceived(URLRequest* request,
                        CompletionOnceCallback,
                        const HttpResponseHeaders* original,
                        scoped_refptr<HttpResponseHeaders>* replacement,
                        const IPEndPoint&,
                        std::optional<GURL>*,
                        const std::optional<SSLInfo>&) override {
    // URLRequest normally discards the body before calling OnReceivedRedirect.
    // Hide Location from its redirect logic only, retaining the original
    // headers on this request so clients receive the entire 3xx response.
    if (original && original->IsRedirect(nullptr)) {
      request->SetUserData(&kRedirectHeadersKey,
                           std::make_unique<RedirectHeaders>(original));
      *replacement =
          base::MakeRefCounted<HttpResponseHeaders>(original->raw_headers());
      (*replacement)->RemoveHeader("Location");
    }
    return OK;
  }
};

}  // namespace

const HttpResponseHeaders* ClientResponseHeaders(const URLRequest& request) {
  const auto* saved = static_cast<const RedirectHeaders*>(
      request.GetUserData(&kRedirectHeadersKey));
  return saved ? saved->headers.get() : request.response_headers();
}

ProxyOptions::ProxyOptions() = default;
ProxyOptions::~ProxyOptions() = default;

std::unique_ptr<URLRequestContext> ProxyOptions::BuildContext(
    const std::string& upstream,
    NetLog* net_log,
    const NetworkTrafficAnnotationTag& annotation) const {
  auto proxy_config = ProxyConfigWithAnnotation::CreateDirect();
  url::SchemeHostPort auth_origin;
  std::string username, password;
  if (!upstream.empty()) {
    if (upstream.size() > 4096 ||
        upstream.find_first_of(" \t\r\n") != std::string::npos)
      return nullptr;
    ProxyServer server;
    if (base::StartsWith(upstream, "socks5://",
                         base::CompareCase::INSENSITIVE_ASCII)) {
      // Chromium SOCKS5 supports unauthenticated operation only.
      server = ProxyUriToProxyServer(upstream, ProxyServer::SCHEME_SOCKS5);
    } else {
      GURL url(upstream.find("://") == std::string::npos ? "http://" + upstream
                                                         : upstream);
      if (!url.is_valid() || !url.SchemeIsHTTPOrHTTPS() || !url.has_host() ||
          url.path() != "/" || url.has_query() || url.has_ref() ||
          (url.has_password() && !url.has_username()))
        return nullptr;
      server = ProxyServer::FromSchemeHostAndPort(
          url.SchemeIs("https") ? ProxyServer::SCHEME_HTTPS
                                : ProxyServer::SCHEME_HTTP,
          url.host(), url.port());
      if (url.has_username()) {
        if (!base::UnescapeBinaryURLComponentSafe(url.username(), false,
                                                  &username) ||
            !base::UnescapeBinaryURLComponentSafe(url.password(), false,
                                                  &password) ||
            username.find(':') != std::string::npos)
          return nullptr;
        auth_origin = url::SchemeHostPort(url);
      }
    }
    if (!server.is_valid() || !server.GetPort())
      return nullptr;
    ProxyConfig config;
    config.proxy_rules().type = ProxyConfig::ProxyRules::Type::PROXY_LIST;
    config.proxy_rules().single_proxies.SetSingleProxyServer(server);
    proxy_config = ProxyConfigWithAnnotation(config, annotation);
  }

  URLRequestContextBuilder builder;
  builder.DisableHttpCache();
  builder.set_network_delegate(std::make_unique<ProxyNetworkDelegate>());
  // Cookies belong to the client, even when connections share a context.
  builder.SetCookieStore(nullptr);
  builder.set_net_log(net_log);
  builder.SetSpdyAndQuicEnabled(true, true);
  if (!host_resolver_rules.empty())
    builder.set_host_mapping_rules(host_resolver_rules);

  HttpNetworkSessionParams params;
  params.enable_http2 = true;
  params.enable_quic = true;
  params.spdy_session_max_recv_window_size = 15 * 1024 * 1024;
  params.http2_settings[spdy::SETTINGS_HEADER_TABLE_SIZE] = 65536;
  params.http2_settings[spdy::SETTINGS_INITIAL_WINDOW_SIZE] = 6 * 1024 * 1024;
  params.http2_settings[spdy::SETTINGS_MAX_CONCURRENT_STREAMS] = 1000;
  params.http2_settings[spdy::SETTINGS_MAX_HEADER_LIST_SIZE] = 262144;
  params.enable_http2_settings_grease = true;
  params.ignore_certificate_errors = insecure;
  builder.set_http_network_session_params(params);

  builder.set_proxy_resolution_service(
      ConfiguredProxyResolutionService::CreateWithoutProxyResolver(
          std::make_unique<ProxyConfigServiceFixed>(proxy_config), nullptr,
          net_log));
  auto context = builder.Build();
  if (!username.empty()) {
    auto* session = context->http_transaction_factory()->GetSession();
    session->http_auth_cache()->Add(
        auth_origin, HttpAuth::AUTH_PROXY, /*realm=*/{},
        HttpAuth::AUTH_SCHEME_BASIC, {}, /*challenge=*/"Basic",
        AuthCredentials(base::UTF8ToUTF16(username),
                        base::UTF8ToUTF16(password)),
        /*path=*/"/");
  }
  return context;
}

}  // namespace net
