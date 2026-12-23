// Copyright 2024 chromium_proxy_exit authors. All rights reserved.
// Use of this source code is governed by a BSD-style license.

#include "net/tools/proxy_exit/mitm_proxy.h"

#include <optional>
#include <set>
#include <utility>

#include "base/base64.h"
#include "base/files/file_util.h"
#include "base/functional/bind.h"
#include "base/logging.h"
#include "base/strings/string_number_conversions.h"
#include "base/strings/string_split.h"
#include "base/strings/string_util.h"
#include "base/strings/stringprintf.h"
#include "base/strings/utf_string_conversions.h"
#include "base/task/single_thread_task_runner.h"
#include "net/base/auth.h"
#include "net/base/elements_upload_data_stream.h"
#include "net/base/io_buffer.h"
#include "net/base/net_errors.h"
#include "net/base/network_handle.h"
#include "net/base/upload_bytes_element_reader.h"
#include "net/cert/cert_verifier.h"
#include "net/cert_net/cert_net_fetcher_url_request.h"
#include "net/filter/filter_source_stream.h"
#include "net/http/http_auth.h"
#include "net/http/http_auth_cache.h"
#include "net/http/http_network_session.h"
#include "net/http/http_response_headers.h"
#include "net/http/http_status_code.h"
#include "net/http/http_transaction_factory.h"
#include "net/log/net_log.h"
#include "net/proxy_resolution/configured_proxy_resolution_service.h"
#include "net/proxy_resolution/proxy_config.h"
#include "net/proxy_resolution/proxy_config_service_fixed.h"
#include "net/proxy_resolution/proxy_config_with_annotation.h"
#include "net/socket/server_socket.h"
#include "net/socket/stream_socket.h"
#include "net/ssl/ssl_server_config.h"
#include "net/tools/proxy_exit/client_request.h"
#include "net/url_request/url_request.h"
#include "net/url_request/url_request_context.h"
#include "net/url_request/url_request_context_builder.h"
#include "third_party/boringssl/src/include/openssl/bio.h"
#include "third_party/boringssl/src/include/openssl/pem.h"
#include "third_party/boringssl/src/include/openssl/pool.h"
#include "url/gurl.h"

namespace net {

namespace {
constexpr int kReadBufSize = 32 * 1024;
constexpr int kClientReadSize = 16 * 1024;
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
    ReadClient();
  }
  ~Connection() override = default;

  void OnReceivedRedirect(URLRequest* r,
                          const RedirectInfo&,
                          bool* d) override {
    *d = false;
  }

  void OnResponseStarted(URLRequest* request, int error) override {
    if (error != OK) {
      LOG(WARNING) << "Connection " << id_
                   << " error: " << ErrorToShortString(error);
      SendError(502);
      return;
    }
    const auto* h = request->response_headers();
    if (!h)
      return SendError(502);
    const int status = h->response_code();
    const bool no_body = request_.method == "HEAD" || status == 204 ||
                         status == 304 || status == 205;
    decoded_ =
        !no_body && !FilterSourceStream::GetContentEncodingTypes(*h).empty();
    if (!decoded_ && !h->HasHeader("Transfer-Encoding") && status != 204) {
      if (auto length = h->GetContentLength())
        expected_ = length->InBytes();
    }
    if (no_body)
      return Write(ResponseHead(), &Connection::Finish);

    // Keep small, known-size replies until EOF so a failed read can still
    // become a 502. Larger and open-ended replies are streamed with
    // backpressure.
    buffer_small_ = expected_ && *expected_ <= kReadBufSize;
    chunked_ = !expected_ && request_.http11;
    body_buf_ = base::MakeRefCounted<IOBufferWithSize>(kReadBufSize);
    ReadResponse();
  }

  void OnReadCompleted(URLRequest* request, int bytes_read) override {
    if (bytes_read < 0 ||
        (bytes_read == 0 && expected_ && received_ != *expected_))
      return FailResponse();
    if (!bytes_read) {
      std::string tail;
      if (!headers_sent_)
        tail = ResponseHead() + small_body_;
      if (chunked_)
        tail += "0\r\n\r\n";
      if (tail.empty())
        return Finish();
      return Write(std::move(tail), &Connection::Finish);
    }

    received_ += bytes_read;
    if (expected_ && received_ > *expected_)
      return FailResponse();
    if (buffer_small_) {
      small_body_.append(body_buf_->data(), bytes_read);
      return Post(&Connection::ReadResponse);
    }

    std::string block;
    if (!headers_sent_) {
      block = ResponseHead();
      headers_sent_ = true;
    }
    if (chunked_)
      block += base::StringPrintf("%x\r\n", static_cast<unsigned>(bytes_read));
    block.append(body_buf_->data(), bytes_read);
    if (chunked_)
      block += "\r\n";
    // Never queue another origin read until this whole block drains.
    Write(std::move(block), &Connection::ReadResponse);
  }

 private:
  StreamSocket* socket() {
    return tls_socket_ ? tls_socket_.get() : client_socket_.get();
  }

  void ReadClient() {
    // Yield between reads. Synchronous socket completions must not recurse.
    if (!head_read_) {
      size_t end = input_.find("\r\n\r\n", search_from_);
      if (end != std::string::npos) {
        if (end > ClientRequest::kMaxHeaderSize)
          return SendError(431);
        int error = request_.ParseHead(std::string_view(input_).substr(0, end),
                                       is_tls_, basic_auth_);
        if (error)
          return SendError(error);
        head_read_ = true;
        input_.erase(0, end + 4);
        if (request_.method == "CONNECT") {
          if (!input_.empty())
            return SendError(400);
          connect_host_ = request_.uri;
          return Write("HTTP/1.1 200 Connection Established\r\n\r\n",
                       &Connection::StartTls);
        }
        if (request_.expect_continue)
          return Write("HTTP/1.1 100 Continue\r\n\r\n",
                       &Connection::ReadClient);
      } else {
        if (input_.size() > ClientRequest::kMaxHeaderSize + 3)
          return SendError(431);
        search_from_ = input_.size() > 3 ? input_.size() - 3 : 0;
      }
    }
    if (head_read_) {
      if (int error = request_.ReadBody(input_))
        return SendError(error);
      if (request_.complete())
        return DoForward();
    }

    auto buf = base::MakeRefCounted<IOBufferWithSize>(kClientReadSize);
    int rv = socket()->Read(
        buf.get(), buf->size(),
        base::BindOnce(&Connection::OnClientData, weak_.GetWeakPtr(), buf));
    if (rv != ERR_IO_PENDING)
      OnClientData(buf, rv);
  }

  void OnClientData(scoped_refptr<IOBuffer> buf, int result) {
    if (result <= 0) {
      if (result == 0 && head_read_)
        return SendError(400);
      return Close();
    }
    input_.append(buf->data(), result);
    Post(&Connection::ReadClient);
  }

  void ResetRequest() {
    request_ = ClientRequest();
    head_read_ = false;
    search_from_ = 0;
  }

  void StartTls() {
    tls_socket_ =
        ssl_context_->CreateSSLServerSocket(std::move(client_socket_));
    int rv = tls_socket_->Handshake(
        base::BindOnce(&Connection::OnTlsHandshake, weak_.GetWeakPtr()));
    if (rv != ERR_IO_PENDING)
      OnTlsHandshake(rv);
  }

  void OnTlsHandshake(int result) {
    if (result != OK)
      return Close();
    ResetRequest();
    is_tls_ = true;
    ReadClient();
  }

  void DoForward() {
    GURL target_url = is_tls_ ? GURL("https://" + connect_host_ + request_.uri)
                              : GURL(request_.uri);
    if (!target_url.is_valid() || !target_url.SchemeIsHTTPOrHTTPS() ||
        (is_tls_ && !request_.uri.starts_with('/')))
      return SendError(400);

    auto upstream = request_.headers.GetHeader("X-Upstream").value_or("");
    request_.StripProxyHeaders();
    URLRequestContext* ctx = proxy_->GetContextForUpstream(upstream);
    url_request_ =
        ctx->CreateRequest(target_url, MAXIMUM_PRIORITY, this,
                           traffic_annotation_, handles::kInvalidNetworkHandle);
    url_request_->set_method(request_.method);
    url_request_->SetExtraRequestHeaders(request_.headers);
    if (!request_.body.empty()) {
      std::vector<std::unique_ptr<UploadElementReader>> readers;
      readers.push_back(
          std::make_unique<UploadOwnedBytesElementReader>(&request_.body));
      url_request_->set_upload(
          std::make_unique<ElementsUploadDataStream>(std::move(readers), 0));
    }
    url_request_->Start();
  }

  void ReadResponse() {
    int rv = url_request_->Read(body_buf_.get(), body_buf_->size());
    if (rv != ERR_IO_PENDING)
      OnReadCompleted(url_request_.get(), rv);
  }

  void FailResponse() {
    // Once the status line has gone out, leave Content-Length unsatisfied or
    // omit the terminating zero chunk. A second status line would corrupt data.
    if (headers_sent_)
      return Close();
    SendError(502);
  }

  std::string ResponseHead() const {
    const auto* h = url_request_->response_headers();
    std::set<std::string> omit = {"connection",
                                  "content-length",
                                  "keep-alive",
                                  "proxy-authenticate",
                                  "proxy-authorization",
                                  "proxy-connection",
                                  "te",
                                  "trailer",
                                  "transfer-encoding",
                                  "upgrade"};
    if (decoded_)
      omit.insert("content-encoding");
    if (auto connection = h->GetNormalizedHeader("Connection")) {
      for (auto token :
           base::SplitStringPiece(*connection, ",", base::TRIM_WHITESPACE,
                                  base::SPLIT_WANT_NONEMPTY))
        omit.insert(base::ToLowerASCII(token));
    }
    std::string out = request_.http11 ? "HTTP/1.1 " : "HTTP/1.0 ";
    out += base::NumberToString(h->response_code()) + " " + h->GetStatusText() +
           "\r\n";
    size_t iter = 0;
    std::string name, value;
    while (h->EnumerateHeaderLines(&iter, &name, &value)) {
      if (!omit.contains(base::ToLowerASCII(name)))
        out += name + ": " + value + "\r\n";
    }
    if (expected_)
      out += "Content-Length: " + base::NumberToString(*expected_) + "\r\n";
    if (chunked_)
      out += "Transfer-Encoding: chunked\r\n";
    return out + "Connection: close\r\n\r\n";
  }

  void Finish() { Close(); }

  using Next = void (Connection::*)();

  void Post(Next next) {
    base::SingleThreadTaskRunner::GetCurrentDefault()->PostTask(
        FROM_HERE, base::BindOnce(next, weak_.GetWeakPtr()));
  }

  // All responses, including CONNECT, errors and interim replies, share one
  // drain path. Do not change protocol or close until the last byte is written.
  void Write(std::string data, Next next) {
    size_t size = data.size();
    auto buf = base::MakeRefCounted<DrainableIOBuffer>(
        base::MakeRefCounted<StringIOBuffer>(std::move(data)), size);
    Drain(buf, next);
  }

  void Drain(scoped_refptr<DrainableIOBuffer> buf, Next next) {
    while (buf->BytesRemaining()) {
      int rv = socket()->Write(buf.get(), buf->BytesRemaining(),
                               base::BindOnce(&Connection::OnWriteDone,
                                              weak_.GetWeakPtr(), buf, next),
                               traffic_annotation_);
      if (rv == ERR_IO_PENDING)
        return;
      if (rv <= 0)
        return Close();
      buf->DidConsume(rv);
    }
    Post(next);
  }

  void OnWriteDone(scoped_refptr<DrainableIOBuffer> buf,
                   Next next,
                   int result) {
    if (result <= 0)
      return Close();
    buf->DidConsume(result);
    Drain(buf, next);
  }

  void SendError(int code) {
    url_request_.reset();
    std::string status = base::NumberToString(code) + " " +
                         std::string(GetHttpReasonPhrase(code));
    std::string response = "HTTP/1.1 " + status + "\r\nConnection: close\r\n";
    if (code == 407)
      response += "Proxy-Authenticate: Basic realm=\"proxy_exit\"\r\n";
    response += "Content-Length: " + base::NumberToString(status.size()) +
                "\r\n\r\n" + status;
    Write(std::move(response), &Connection::Close);
  }

  void Close() {
    weak_.InvalidateWeakPtrs();
    url_request_.reset();
    tls_socket_.reset();
    if (client_socket_)
      client_socket_->Disconnect();
    if (close_cb_)
      std::move(close_cb_).Run(id_);
  }

  unsigned int id_;
  std::unique_ptr<StreamSocket> client_socket_;
  std::string basic_auth_;
  SSLServerContext* ssl_context_;
  MitmProxy* proxy_;
  const NetworkTrafficAnnotationTag& traffic_annotation_;
  base::OnceCallback<void(unsigned int)> close_cb_;

  ClientRequest request_;
  std::string input_;
  size_t search_from_ = 0;
  bool head_read_ = false;
  std::string connect_host_;
  bool is_tls_ = false;
  std::optional<uint64_t> expected_;
  uint64_t received_ = 0;
  bool buffer_small_ = false;
  bool headers_sent_ = false;
  bool decoded_ = false;
  bool chunked_ = false;
  std::string small_body_;

  std::unique_ptr<SSLServerSocket> tls_socket_;
  std::unique_ptr<URLRequest> url_request_;
  scoped_refptr<IOBufferWithSize> body_buf_;
  base::WeakPtrFactory<Connection> weak_{this};
};

// ======================== MitmProxy ========================

MitmProxy::MitmProxy(std::unique_ptr<ServerSocket> server_socket,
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
    listen_user_ =
        "Basic " + base::Base64Encode(listen_user + ":" + listen_pass);

  CHECK(LoadCert(cert_path, key_path)) << "Failed to load certificate";

  base::SingleThreadTaskRunner::GetCurrentDefault()->PostTask(
      FROM_HERE,
      base::BindOnce(&MitmProxy::DoAcceptLoop, weak_ptr_factory_.GetWeakPtr()));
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
    if (!x509)
      break;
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
                  std::string(proxy_url.port().empty() ? std::string_view("80")
                                                       : proxy_url.port());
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
      &accepted_socket_, base::BindOnce(&MitmProxy::OnAcceptComplete,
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
        id, std::move(accepted_socket_), listen_user_, ssl_context_.get(), this,
        traffic_annotation_,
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
                       if (self)
                         self->connections_.erase(id);
                     },
                     weak_ptr_factory_.GetWeakPtr(), id));
}

}  // namespace net
