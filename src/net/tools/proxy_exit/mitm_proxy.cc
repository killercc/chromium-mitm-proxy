// Copyright 2024 chromium_proxy_exit authors. All rights reserved.
// Use of this source code is governed by a BSD-style license.

#include "net/tools/proxy_exit/mitm_proxy.h"

#include <cstring>
#include <utility>

#include "base/base64.h"
#include "base/files/file_util.h"
#include "base/functional/bind.h"
#include "base/logging.h"
#include "base/strings/string_number_conversions.h"
#include "base/strings/string_util.h"
#include "base/strings/stringprintf.h"
#include "base/strings/utf_string_conversions.h"
#include "base/task/single_thread_task_runner.h"
#include "net/base/elements_upload_data_stream.h"
#include "net/base/io_buffer.h"
#include "net/base/net_errors.h"
#include "net/base/network_handle.h"
#include "net/base/upload_bytes_element_reader.h"
#include "net/cert/cert_verifier.h"
#include "net/cert_net/cert_net_fetcher_url_request.h"
#include "net/http/http_network_session.h"
#include "net/log/net_log.h"
#include "net/proxy_resolution/configured_proxy_resolution_service.h"
#include "net/proxy_resolution/proxy_config.h"
#include "net/proxy_resolution/proxy_config_service_fixed.h"
#include "net/proxy_resolution/proxy_config_with_annotation.h"
#include "net/url_request/url_request_context_builder.h"
#include "net/base/auth.h"
#include "net/http/http_auth.h"
#include "net/http/http_auth_cache.h"
#include "net/http/http_network_session.h"
#include "net/http/http_request_headers.h"
#include "net/http/http_response_headers.h"
#include "net/http/http_transaction_factory.h"
#include "net/socket/server_socket.h"
#include "net/socket/stream_socket.h"
#include "net/ssl/ssl_server_config.h"
#include "net/url_request/url_request.h"
#include "net/url_request/url_request_context.h"
#include "third_party/boringssl/src/include/openssl/bio.h"
#include "third_party/boringssl/src/include/openssl/pem.h"
#include "third_party/boringssl/src/include/openssl/pool.h"
#include "url/gurl.h"

namespace net {

namespace {
constexpr int kReadBufSize = 64 * 1024;
constexpr size_t kMaxHeaderSize = 256 * 1024;
}  // namespace

// ======================== Connection ========================

class MitmProxy::Connection : public URLRequest::Delegate {
 public:
  Connection(unsigned int id,
             std::unique_ptr<StreamSocket> socket,
             const std::string& basic_auth,
             SSLServerContext* ssl_context,
             MitmProxy* proxy,
             const NetworkTrafficAnnotationTag& traffic_annotation,
             base::OnceCallback<void(unsigned int)> close_cb)
      : id_(id),
        client_socket_(std::move(socket)),
        basic_auth_(basic_auth),
        ssl_context_(ssl_context),
        proxy_(proxy),
        traffic_annotation_(traffic_annotation),
        close_cb_(std::move(close_cb)) {
    ReadHeaders();
  }
  ~Connection() override = default;

  void OnReceivedRedirect(URLRequest* r, const RedirectInfo&, bool* d) override {
    *d = false;
  }

  void OnResponseStarted(URLRequest* request, int error) override {
    if (error != OK) {
      LOG(WARNING) << "Connection " << id_ << " error: "
                   << ErrorToShortString(error);
      SendError(502, "Bad Gateway");
      return;
    }
    response_body_.clear();
    BufferBody();
  }

  void OnReadCompleted(URLRequest* request, int bytes_read) override {
    if (bytes_read <= 0) {
      SendFullResponse();
      return;
    }
    response_body_.append(body_buf_->data(), bytes_read);
    BufferBody();
  }

 private:
  void ReadHeaders() {
    auto buf = base::MakeRefCounted<IOBufferWithSize>(kReadBufSize);
    StreamSocket* sock = tls_socket_ ? tls_socket_.get() : client_socket_.get();
    int rv = sock->Read(
        buf.get(), kReadBufSize,
        base::BindOnce(&Connection::OnHeaderData, base::Unretained(this), buf));
    if (rv != ERR_IO_PENDING)
      OnHeaderData(buf, rv);
  }

  void OnHeaderData(scoped_refptr<IOBuffer> buf, int result) {
    if (result <= 0) { Close(); return; }
    header_buf_.append(buf->data(), result);
    if (header_buf_.size() > kMaxHeaderSize) { SendError(400, "Too Large"); return; }
    size_t end = header_buf_.find("\r\n\r\n");
    if (end == std::string::npos) { ReadHeaders(); return; }
    ParseAndDispatch(end);
  }

  void ParseAndDispatch(size_t header_end) {
    size_t fl_end = header_buf_.find("\r\n");
    size_t sp1 = header_buf_.find(' ');
    size_t sp2 = header_buf_.find(' ', sp1 + 1);
    if (sp1 == std::string::npos || sp2 == std::string::npos ||
        sp1 >= fl_end || sp2 >= fl_end) {
      SendError(400, "Bad Request"); return;
    }

    method_ = header_buf_.substr(0, sp1);
    uri_ = header_buf_.substr(sp1 + 1, sp2 - sp1 - 1);

    HttpRequestHeaders headers;
    size_t hdr_start = fl_end + 2;
    if (hdr_start < header_end)
      headers.AddHeadersFromString(
          header_buf_.substr(hdr_start, header_end - hdr_start));

    if (!basic_auth_.empty() && !is_tls_) {
      auto auth = headers.GetHeader(HttpRequestHeaders::kProxyAuthorization);
      if (auth != basic_auth_) { SendError(407, "Auth Required"); return; }
    }

    request_body_ = header_buf_.substr(header_end + 4);
    request_headers_ = headers;
    header_buf_.clear();

    if (method_ == "CONNECT") {
      DoConnect();
    } else {
      DoForward();
    }
  }

  void DoConnect() {
    connect_host_ = uri_;
    std::string resp = "HTTP/1.1 200 Connection Established\r\n\r\n";
    auto buf = base::MakeRefCounted<IOBufferWithSize>(resp.size());
    memcpy(buf->data(), resp.data(), resp.size());
    int rv = client_socket_->Write(
        buf.get(), resp.size(),
        base::BindOnce(&Connection::OnConnectSent, base::Unretained(this)),
        traffic_annotation_);
    if (rv != ERR_IO_PENDING)
      OnConnectSent(rv);
  }

  void OnConnectSent(int result) {
    if (result < 0) { Close(); return; }
    // Wrap with TLS using pre-loaded cert (no keygen!)
    tls_socket_ = ssl_context_->CreateSSLServerSocket(
        std::move(client_socket_));
    int rv = tls_socket_->Handshake(
        base::BindOnce(&Connection::OnTlsHandshake, base::Unretained(this)));
    if (rv != ERR_IO_PENDING)
      OnTlsHandshake(rv);
  }

  void OnTlsHandshake(int result) {
    if (result != OK) {
      LOG(WARNING) << "Connection " << id_ << " TLS failed: "
                   << ErrorToShortString(result);
      Close(); return;
    }
    header_buf_.clear();
    request_body_.clear();
    is_tls_ = true;
    ReadHeaders();
  }

  void DoForward() {
    GURL target_url;
    if (is_tls_) {
      std::string scheme = "https";
      auto colon = connect_host_.find(':');
      if (colon != std::string::npos) {
        std::string port = connect_host_.substr(colon + 1);
        if (port == "80") scheme = "http";
      }
      if (uri_.find("://") != std::string::npos)
        target_url = GURL(uri_);
      else
        target_url = GURL(scheme + "://" + connect_host_ + uri_);
    } else {
      target_url = GURL(uri_);
    }

    if (!target_url.is_valid()) { SendError(400, "Invalid URL"); return; }

    // Check for per-request upstream proxy
    std::string upstream;
    auto x_upstream = request_headers_.GetHeader("X-Upstream");
    if (x_upstream.has_value()) {
      upstream = *x_upstream;
      request_headers_.RemoveHeader("X-Upstream");
    }

    LOG(INFO) << "Connection " << id_ << " " << method_ << " "
              << target_url.spec()
              << (upstream.empty() ? "" : " via " + upstream);

    request_headers_.RemoveHeader(HttpRequestHeaders::kProxyAuthorization);
    request_headers_.RemoveHeader(HttpRequestHeaders::kProxyConnection);
    request_headers_.RemoveHeader(HttpRequestHeaders::kAcceptEncoding);

    URLRequestContext* ctx = proxy_->GetContextForUpstream(upstream);
    url_request_ = ctx->CreateRequest(
        target_url, MAXIMUM_PRIORITY, this, traffic_annotation_, handles::kInvalidNetworkHandle);
    url_request_->set_method(method_);
    url_request_->SetExtraRequestHeaders(request_headers_);

    if (!request_body_.empty()) {
      auto reader = std::make_unique<UploadBytesElementReader>(
          base::as_byte_span(request_body_));
      std::vector<std::unique_ptr<UploadElementReader>> readers;
      readers.push_back(std::move(reader));
      url_request_->set_upload(
          std::make_unique<ElementsUploadDataStream>(std::move(readers), 0));
    }

    url_request_->Start();
  }

  void BufferBody() {
    body_buf_ = base::MakeRefCounted<IOBufferWithSize>(kReadBufSize);
    int rv = url_request_->Read(body_buf_.get(), kReadBufSize);
    if (rv == ERR_IO_PENDING) return;
    OnReadCompleted(url_request_.get(), rv);
  }

  void SendFullResponse() {
    const auto* h = url_request_->response_headers();
    if (!h) { SendError(502, "No Response"); return; }

    std::string out = h->GetStatusLine() + "\r\n";
    size_t iter = 0;
    std::string name, value;
    while (h->EnumerateHeaderLines(&iter, &name, &value)) {
      if (base::EqualsCaseInsensitiveASCII(name, "Transfer-Encoding") ||
          base::EqualsCaseInsensitiveASCII(name, "Connection") ||
          base::EqualsCaseInsensitiveASCII(name, "Content-Length") ||
          base::EqualsCaseInsensitiveASCII(name, "Content-Encoding"))
        continue;
      out += name + ": " + value + "\r\n";
    }
    out += "Content-Length: " + base::NumberToString(response_body_.size()) + "\r\n";
    out += "Connection: close\r\n\r\n";
    out += response_body_;

    auto buf = base::MakeRefCounted<IOBufferWithSize>(out.size());
    memcpy(buf->data(), out.data(), out.size());
    auto drain = base::MakeRefCounted<DrainableIOBuffer>(std::move(buf), out.size());
    WriteAll(drain);
  }

  void WriteAll(scoped_refptr<DrainableIOBuffer> buf) {
    StreamSocket* sock = tls_socket_ ? tls_socket_.get() : client_socket_.get();
    while (buf->BytesRemaining() > 0) {
      int rv = sock->Write(
          buf.get(), buf->BytesRemaining(),
          base::BindOnce(&Connection::OnWriteDone, base::Unretained(this), buf),
          traffic_annotation_);
      if (rv == ERR_IO_PENDING) return;
      if (rv <= 0) { Close(); return; }
      buf->DidConsume(rv);
    }
    Close();
  }

  void OnWriteDone(scoped_refptr<DrainableIOBuffer> buf, int result) {
    if (result <= 0) { Close(); return; }
    buf->DidConsume(result);
    if (buf->BytesRemaining() > 0) WriteAll(buf);
    else Close();
  }

  void SendError(int code, const char* msg) {
    std::string body = base::StringPrintf("<h1>%d %s</h1>", code, msg);
    std::string resp = base::StringPrintf(
        "HTTP/1.1 %d %s\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
        code, msg, body.size(), body.c_str());
    auto buf = base::MakeRefCounted<IOBufferWithSize>(resp.size());
    memcpy(buf->data(), resp.data(), resp.size());
    StreamSocket* sock = tls_socket_ ? tls_socket_.get() : client_socket_.get();
    sock->Write(buf.get(), resp.size(),
                base::BindOnce([](int) {}), traffic_annotation_);
    Close();
  }

  void Close() {
    url_request_.reset();
    tls_socket_.reset();
    if (client_socket_) client_socket_->Disconnect();
    if (close_cb_) std::move(close_cb_).Run(id_);
  }

  unsigned int id_;
  std::unique_ptr<StreamSocket> client_socket_;
  std::string basic_auth_;
  SSLServerContext* ssl_context_;
  MitmProxy* proxy_;
  const NetworkTrafficAnnotationTag& traffic_annotation_;
  base::OnceCallback<void(unsigned int)> close_cb_;

  std::string header_buf_;
  std::string method_;
  std::string uri_;
  std::string connect_host_;
  std::string request_body_;
  HttpRequestHeaders request_headers_;
  bool is_tls_ = false;
  std::string response_body_;

  std::unique_ptr<SSLServerSocket> tls_socket_;
  std::unique_ptr<URLRequest> url_request_;
  scoped_refptr<IOBufferWithSize> body_buf_;
};

// ======================== MitmProxy ========================

MitmProxy::MitmProxy(
    std::unique_ptr<ServerSocket> server_socket,
    const std::string& listen_user,
    const std::string& listen_pass,
    const std::string& cert_path,
    const std::string& key_path,
    bool insecure,
    URLRequestContext* default_context,
    NetLog* net_log,
    const NetworkTrafficAnnotationTag& traffic_annotation)
    : listen_socket_(std::move(server_socket)),
      insecure_(insecure),
      default_context_(default_context),
      net_log_(net_log),
      traffic_annotation_(traffic_annotation) {
  if (!listen_user.empty() || !listen_pass.empty())
    listen_user_ = "Basic " + base::Base64Encode(listen_user + ":" + listen_pass);

  CHECK(LoadCert(cert_path, key_path)) << "Failed to load certificate";

  base::SingleThreadTaskRunner::GetCurrentDefault()->PostTask(
      FROM_HERE, base::BindOnce(&MitmProxy::DoAcceptLoop,
                                weak_ptr_factory_.GetWeakPtr()));
}

MitmProxy::~MitmProxy() = default;

bool MitmProxy::LoadCert(const std::string& cert_path,
                         const std::string& key_path) {
  std::string cert_pem, key_pem;
  if (!base::ReadFileToString(base::FilePath(cert_path), &cert_pem)) {
    LOG(ERROR) << "Cannot read cert: " << cert_path;
    return false;
  }
  if (!base::ReadFileToString(base::FilePath(key_path), &key_pem)) {
    LOG(ERROR) << "Cannot read key: " << key_path;
    return false;
  }

  // Parse private key
  bssl::UniquePtr<BIO> key_bio(BIO_new_mem_buf(key_pem.data(), key_pem.size()));
  bssl::UniquePtr<EVP_PKEY> pkey(
      PEM_read_bio_PrivateKey(key_bio.get(), nullptr, nullptr, nullptr));
  if (!pkey) {
    LOG(ERROR) << "Invalid private key";
    return false;
  }

  // Parse certificate chain (may have multiple certs in PEM)
  std::vector<bssl::UniquePtr<CRYPTO_BUFFER>> chain;
  bssl::UniquePtr<BIO> cert_bio(
      BIO_new_mem_buf(cert_pem.data(), cert_pem.size()));
  while (true) {
    X509* x509 = PEM_read_bio_X509(cert_bio.get(), nullptr, nullptr, nullptr);
    if (!x509) break;
    uint8_t* der = nullptr;
    int der_len = i2d_X509(x509, &der);
    X509_free(x509);
    if (der_len > 0) {
      chain.push_back(bssl::UniquePtr<CRYPTO_BUFFER>(
          CRYPTO_BUFFER_new(der, der_len, nullptr)));
      OPENSSL_free(der);
    }
  }

  if (chain.empty()) {
    LOG(ERROR) << "No certificate found in " << cert_path;
    return false;
  }

  SSLServerConfig ssl_config;
  SSLServerCredential cred;
  cred.cert_chain = std::move(chain);
  cred.pkey = std::move(pkey);
  std::vector<SSLServerCredential> creds;
  creds.push_back(std::move(cred));

  ssl_context_ = CreateSSLServerContext(std::move(creds), ssl_config);
  LOG(INFO) << "Loaded MITM cert from " << cert_path;
  return true;
}

URLRequestContext* MitmProxy::GetContextForUpstream(
    const std::string& upstream) {
  if (upstream.empty())
    return default_context_;

  auto it = upstream_contexts_.find(upstream);
  if (it != upstream_contexts_.end())
    return it->second.get();

  // Build a new context for this upstream
  URLRequestContextBuilder builder;
  builder.DisableHttpCache();
  builder.set_net_log(net_log_);
  builder.SetSpdyAndQuicEnabled(true, true);

  HttpNetworkSessionParams params;
  params.enable_http2 = true;
  params.enable_quic = true;
  params.spdy_session_max_recv_window_size = 15 * 1024 * 1024;
  params.http2_settings[spdy::SETTINGS_HEADER_TABLE_SIZE] = 65536;
  params.http2_settings[spdy::SETTINGS_INITIAL_WINDOW_SIZE] = 6 * 1024 * 1024;
  params.http2_settings[spdy::SETTINGS_MAX_CONCURRENT_STREAMS] = 1000;
  params.http2_settings[spdy::SETTINGS_MAX_HEADER_LIST_SIZE] = 262144;
  params.enable_http2_settings_grease = true;
  params.ignore_certificate_errors = insecure_;
  builder.set_http_network_session_params(params);

  // Parse upstream URL: extract user:pass and build clean proxy URI
  GURL proxy_url(upstream);
  std::string clean_proxy;
  std::string auth_user, auth_pass;
  if (proxy_url.is_valid() && proxy_url.has_host()) {
    clean_proxy = std::string(proxy_url.scheme()) + "://" +
                  std::string(proxy_url.host()) + ":" +
                  std::string(proxy_url.port().empty()
                      ? std::string_view("80") : proxy_url.port());
    if (proxy_url.has_username())
      auth_user = proxy_url.username();
    if (proxy_url.has_password())
      auth_pass = proxy_url.password();
  } else {
    clean_proxy = upstream;
  }

  ProxyConfig pc;
  pc.proxy_rules().type = ProxyConfig::ProxyRules::Type::PROXY_LIST;
  pc.proxy_rules().ParseFromString(clean_proxy);
  auto svc = ConfiguredProxyResolutionService::CreateWithoutProxyResolver(
      std::make_unique<ProxyConfigServiceFixed>(
          ProxyConfigWithAnnotation(pc, traffic_annotation_)),
      nullptr, net_log_);
  svc->ForceReloadProxyConfig();
  builder.set_proxy_resolution_service(std::move(svc));

  auto fetcher = base::MakeRefCounted<CertNetFetcherURLRequest>();
  builder.SetCertVerifier(CertVerifier::CreateDefault(std::move(fetcher)));

  auto ctx = builder.Build();

  // Set proxy authentication if credentials were provided
  if (!auth_user.empty()) {
    auto* session = ctx->http_transaction_factory()->GetSession();
    auto* auth_cache = session->http_auth_cache();
    url::SchemeHostPort proxy_origin(proxy_url);
    auth_cache->Add(proxy_origin, HttpAuth::AUTH_PROXY,
                    /*realm=*/{}, HttpAuth::AUTH_SCHEME_BASIC, {},
                    /*challenge=*/"Basic",
                    AuthCredentials(base::UTF8ToUTF16(auth_user),
                                   base::UTF8ToUTF16(auth_pass)),
                    /*path=*/"/");
  }

  auto* raw = ctx.get();
  upstream_contexts_[upstream] = std::move(ctx);

  LOG(INFO) << "Created context for upstream: " << upstream;
  return raw;
}

void MitmProxy::DoAcceptLoop() {
  int result = listen_socket_->Accept(
      &accepted_socket_,
      base::BindOnce(&MitmProxy::OnAcceptComplete,
                     weak_ptr_factory_.GetWeakPtr()));
  if (result != ERR_IO_PENDING)
    HandleAcceptResult(result);
}

void MitmProxy::OnAcceptComplete(int result) {
  HandleAcceptResult(result);
}

void MitmProxy::HandleAcceptResult(int result) {
  if (result == OK) {
    unsigned int id = next_id_++;
    auto conn = std::make_unique<Connection>(
        id, std::move(accepted_socket_), listen_user_, ssl_context_.get(),
        this, traffic_annotation_,
        base::BindOnce(&MitmProxy::OnConnectionClosed,
                       weak_ptr_factory_.GetWeakPtr()));
    connections_[id] = std::move(conn);
  }
  DoAcceptLoop();
}

void MitmProxy::OnConnectionClosed(unsigned int id) {
  base::SingleThreadTaskRunner::GetCurrentDefault()->PostTask(
      FROM_HERE, base::BindOnce(
          [](base::WeakPtr<MitmProxy> self, unsigned int id) {
            if (self) self->connections_.erase(id);
          }, weak_ptr_factory_.GetWeakPtr(), id));
}

}  // namespace net
