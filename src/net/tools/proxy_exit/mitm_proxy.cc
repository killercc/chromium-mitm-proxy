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
#include "base/task/single_thread_task_runner.h"
#include "base/timer/timer.h"
#include "crypto/keypair.h"
#include "net/base/elements_upload_data_stream.h"
#include "net/base/io_buffer.h"
#include "net/base/net_errors.h"
#include "net/base/network_handle.h"
#include "net/base/upload_bytes_element_reader.h"
#include "net/cert/x509_util.h"
#include "net/filter/filter_source_stream.h"
#include "net/http/http_response_headers.h"
#include "net/http/http_status_code.h"
#include "net/log/net_log.h"
#include "net/socket/server_socket.h"
#include "net/socket/stream_socket.h"
#include "net/ssl/ssl_server_config.h"
#include "net/tools/proxy_exit/client_request.h"
#include "net/tools/proxy_exit/proxy_options.h"
#include "net/url_request/url_request.h"
#include "net/url_request/url_request_context.h"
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
    BeginRequest();
  }
  ~Connection() override = default;

  void OnReceivedRedirect(URLRequest* request,
                          const RedirectInfo&,
                          bool* defer_redirect) override {
    // Synthetic redirects (for example, internal scheme upgrades) have no body.
    *defer_redirect = true;
    if (!request->response_headers())
      return SendError(502);
    expected_ = 0;
    headers_sent_ = true;
    Write(ResponseHead(), &Connection::Finish);
  }

  void OnResponseStarted(URLRequest* request, int error) override {
    if (error != OK) {
      LOG(WARNING) << "Connection " << id_
                   << " error: " << ErrorToShortString(error);
      SendError(502);
      return;
    }
    Progress();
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
    if (no_body) {
      headers_sent_ = true;
      return Write(ResponseHead(), &Connection::Finish);
    }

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
      headers_sent_ = true;
      return Write(std::move(tail), &Connection::Finish);
    }

    Progress();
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

  void Deadline(int seconds) {
    deadline_.Start(FROM_HERE, base::Seconds(seconds), this,
                    &Connection::OnTimeout);
  }

  void Progress() {
    idle_.Start(FROM_HERE, base::Seconds(proxy_->options_.idle_timeout), this,
                &Connection::OnTimeout);
  }

  void OnTimeout() {
    ++proxy_->timeouts_;
    // Never interleave an HTTP error with TLS or a partially written reply.
    if (writing_ || headers_sent_ || (tls_socket_ && !is_tls_) ||
        (!head_read_ && input_.empty()))
      return Close();
    SendError(url_request_ ? 504 : 408);
  }

  void BeginRequest() {
    Deadline(proxy_->options_.header_timeout);
    Progress();
    ReadClient();
  }

  void ReadClient() {
    // Yield between reads. Synchronous socket completions must not recurse.
    if (!input_.empty() && started_.is_null())
      started_ = base::TimeTicks::Now();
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
        Deadline(proxy_->options_.request_timeout);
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
      const size_t limit =
          static_cast<size_t>(proxy_->options_.upload_budget_mib) << 20;
      const size_t available = limit - proxy_->upload_bytes_ + reserved_;
      if (int error = request_.ReadBody(input_, available))
        return SendError(error);
      // UploadOwnedBytesElementReader takes this backing allocation. Charge
      // it to the request until the URLRequest is destroyed.
      proxy_->upload_bytes_ += request_.body.capacity() - reserved_;
      reserved_ = request_.body.capacity();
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
    Progress();
    input_.append(buf->data(), result);
    Post(&Connection::ReadClient);
  }

  void ReleaseUpload() {
    url_request_.reset();
    std::vector<char>().swap(request_.body);
    proxy_->upload_bytes_ -= std::exchange(reserved_, 0);
  }

  void ResetRequest() {
    ReleaseUpload();
    body_buf_.reset();
    expected_.reset();
    received_ = 0;
    buffer_small_ = headers_sent_ = decoded_ = chunked_ = false;
    small_body_.clear();
    request_ = ClientRequest();
    head_read_ = false;
    search_from_ = 0;
  }

  void StartTls() {
    Deadline(proxy_->options_.handshake_timeout);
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
    started_ = {};
    is_tls_ = true;
    BeginRequest();
  }

  void DoForward() {
    GURL target_url = is_tls_ ? GURL("https://" + connect_host_ + request_.uri)
                              : GURL(request_.uri);
    if (!target_url.is_valid() || !target_url.SchemeIsHTTPOrHTTPS() ||
        (is_tls_ && !request_.uri.starts_with('/')))
      return SendError(400);

    auto upstream = request_.headers.GetHeader("X-Upstream").value_or("");
    request_.StripProxyHeaders();
    auto ctx = proxy_->GetContextForUpstream(upstream);
    if (!ctx.has_value())
      return SendError(ctx.error());
    url_request_ = (*ctx)->CreateRequest(target_url, MAXIMUM_PRIORITY, this,
                                         traffic_annotation_,
                                         handles::kInvalidNetworkHandle);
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
    const auto* h = ClientResponseHeaders(*url_request_);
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
    return out + (request_.keep_alive ? "\r\n" : "Connection: close\r\n\r\n");
  }

  void RecordRequest(bool failed) {
    if (started_.is_null())
      return;
    ++proxy_->requests_;
    if (failed)
      ++proxy_->failures_;
    proxy_->elapsed_ += base::TimeTicks::Now() - started_;
    started_ = {};
  }

  void Finish() {
    RecordRequest(false);
    if (!request_.keep_alive)
      return Close();
    // Reuse only the client transport. Authentication, body framing, upstream
    // selection and response state are evaluated afresh for each message.
    ResetRequest();
    BeginRequest();
  }

  using Next = void (Connection::*)();

  void Post(Next next) {
    base::SingleThreadTaskRunner::GetCurrentDefault()->PostTask(
        FROM_HERE, base::BindOnce(next, weak_.GetWeakPtr()));
  }

  // All responses, including CONNECT, errors and interim replies, share one
  // drain path. Do not change protocol or close until the last byte is written.
  void Write(std::string data, Next next) {
    writing_ = true;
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
      Progress();
      buf->DidConsume(rv);
    }
    writing_ = false;
    Post(next);
  }

  void OnWriteDone(scoped_refptr<DrainableIOBuffer> buf,
                   Next next,
                   int result) {
    if (result <= 0)
      return Close();
    Progress();
    buf->DidConsume(result);
    Drain(buf, next);
  }

  void SendError(int code) {
    // A client read may still be pending when the deadline fires.
    weak_.InvalidateWeakPtrs();
    deadline_.Stop();
    Progress();
    headers_sent_ = true;
    ReleaseUpload();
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
    RecordRequest(true);
    deadline_.Stop();
    idle_.Stop();
    weak_.InvalidateWeakPtrs();
    ReleaseUpload();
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

  base::TimeTicks started_;
  base::OneShotTimer deadline_;
  base::OneShotTimer idle_;
  bool writing_ = false;
  size_t reserved_ = 0;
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
                     const ProxyOptions& options,
                     URLRequestContext* default_context,
                     NetLog* net_log,
                     const NetworkTrafficAnnotationTag& traffic_annotation)
    : listen_socket_(std::move(server_socket)),
      options_(options),
      default_context_(default_context),
      net_log_(net_log),
      traffic_annotation_(traffic_annotation) {
  if (!options.user.empty() || !options.pass.empty())
    listen_user_ =
        "Basic " + base::Base64Encode(options.user + ":" + options.pass);
}

MitmProxy::~MitmProxy() = default;

bool MitmProxy::Start() {
  SSLServerCredential cred;
  if (!options_.ca_cert.empty() || !options_.ca_key.empty()) {
    if (options_.ca_cert.empty() || options_.ca_key.empty()) {
      LOG(ERROR) << "Set both --ca-cert and --ca-key";
      return false;
    }
    if (!LoadCert(options_.ca_cert, options_.ca_key, cred))
      return false;
  } else if (base::PathExists(base::FilePath("ca.crt")) ||
             base::PathExists(base::FilePath("ca.key"))) {
    if (!LoadCert("ca.crt", "ca.key", cred))
      return false;
  } else {
    // A single ephemeral leaf for local use. No CA or trust-store changes.
    auto key = crypto::keypair::PrivateKey::GenerateEcP256();
    const auto now = base::Time::Now();
    std::string der;
    if (!x509_util::CreateSelfSignedCert(
            key.key(), x509_util::DIGEST_SHA256, "CN=proxy_exit", 1,
            now - base::Minutes(5), now + base::Days(365), {}, &der))
      return false;
    cred.pkey = bssl::UpRef(key.key());
    cred.cert_chain.push_back(
        x509_util::CreateCryptoBuffer(base::as_byte_span(der)));
    LOG(INFO) << "Using a temporary in-memory server certificate";
  }
  std::vector<SSLServerCredential> creds;
  creds.push_back(std::move(cred));
  ssl_context_ = CreateSSLServerContext(std::move(creds), SSLServerConfig());
  if (!ssl_context_)
    return false;
  if (options_.stats_interval > 0)
    stats_timer_.Start(FROM_HERE, base::Seconds(options_.stats_interval), this,
                       &MitmProxy::LogStats);
  DoAcceptLoop();
  return true;
}

bool MitmProxy::LoadCert(const std::string& cert_path,
                         const std::string& key_path,
                         SSLServerCredential& cred) {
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
    if (chain.empty() && !X509_check_private_key(x509, pkey.get())) {
      X509_free(x509);
      LOG(ERROR) << "Private key does not match the server certificate";
      return false;
    }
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

  cred.cert_chain = std::move(chain);
  cred.pkey = std::move(pkey);
  return true;
}

base::expected<URLRequestContext*, int> MitmProxy::GetContextForUpstream(
    const std::string& upstream) {
  if (upstream.empty() || upstream == options_.upstream_proxy)
    return default_context_;
  if (options_.max_upstreams == 0)
    return base::unexpected(403);

  auto it = upstream_contexts_.Get(upstream);
  if (it != upstream_contexts_.end())
    return it->second.get();

  if (upstream_contexts_.size() >=
      static_cast<size_t>(options_.max_upstreams)) {
    auto candidate = upstream_contexts_.rbegin();
    while (candidate != upstream_contexts_.rend() &&
           !candidate->second->url_requests()->empty())
      ++candidate;
    if (candidate == upstream_contexts_.rend())
      return base::unexpected(503);
    upstream_contexts_.Erase(candidate);
  }
  auto ctx = options_.BuildContext(upstream, net_log_, traffic_annotation_);
  if (!ctx)
    return base::unexpected(400);
  return upstream_contexts_.Put(upstream, std::move(ctx))->second.get();
}

void MitmProxy::LogStats() {
  // Report only aggregate counters. Never include URLs, headers or credentials.
  const double mean_ms = requests_ ? elapsed_.InMillisecondsF() / requests_ : 0;
  LOG(INFO) << "stats active=" << connections_.size()
            << " upstreams=" << upstream_contexts_.size()
            << " upload_bytes=" << upload_bytes_ << " requests=" << requests_
            << " proxy_errors=" << failures_ << " timeouts=" << timeouts_
            << " mean_ms=" << mean_ms;
}

void MitmProxy::DoAcceptLoop() {
  if (connections_.size() >= static_cast<size_t>(options_.max_connections))
    return;
  int result = listen_socket_->Accept(
      &accepted_socket_, base::BindOnce(&MitmProxy::OnAcceptComplete,
                                        weak_ptr_factory_.GetWeakPtr()));
  if (result != ERR_IO_PENDING)
    OnAcceptComplete(result);
}

void MitmProxy::OnAcceptComplete(int result) {
  if (result == OK) {
    const unsigned int id = next_id_++;
    connections_[id] = std::make_unique<Connection>(
        id, std::move(accepted_socket_), listen_user_, ssl_context_.get(), this,
        traffic_annotation_,
        base::BindOnce(&MitmProxy::OnConnectionClosed,
                       weak_ptr_factory_.GetWeakPtr()));
    if (connections_.size() >= static_cast<size_t>(options_.max_connections))
      return;  // Leave the rest in the OS backlog until a slot is released.
  }
  // Avoid recursion on synchronous accepts and back off on resource errors.
  base::SingleThreadTaskRunner::GetCurrentDefault()->PostDelayedTask(
      FROM_HERE,
      base::BindOnce(&MitmProxy::DoAcceptLoop, weak_ptr_factory_.GetWeakPtr()),
      result == OK ? base::TimeDelta() : base::Milliseconds(100));
}

void MitmProxy::OnConnectionClosed(unsigned int id) {
  base::SingleThreadTaskRunner::GetCurrentDefault()->PostTask(
      FROM_HERE, base::BindOnce(&MitmProxy::RemoveConnection,
                                weak_ptr_factory_.GetWeakPtr(), id));
}

void MitmProxy::RemoveConnection(unsigned int id) {
  bool full =
      connections_.size() == static_cast<size_t>(options_.max_connections);
  if (connections_.erase(id) && full)
    DoAcceptLoop();
}

}  // namespace net
