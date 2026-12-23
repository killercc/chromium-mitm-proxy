// Copyright 2026 Chromium MITM Proxy authors. All rights reserved.

#ifndef NET_TOOLS_CMITM_CLIENT_REQUEST_H_
#define NET_TOOLS_CMITM_CLIENT_REQUEST_H_

#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "net/http/http_request_headers.h"

namespace net {

class HttpChunkedDecoder;

// One HTTP/1 message. Any pipelined bytes remain in the caller's input buffer.
class ClientRequest {
 public:
  ClientRequest();
  ~ClientRequest();
  ClientRequest(ClientRequest&&);
  ClientRequest& operator=(ClientRequest&&);
  static constexpr size_t kMaxHeaderSize = 256 * 1024;
  static constexpr size_t kMaxBodySize = 16 * 1024 * 1024;

  // Return zero on success, otherwise an HTTP error status.
  int ParseHead(std::string_view head, bool tls, std::string_view auth);
  int ReadBody(std::string& input, size_t budget);
  bool complete() const;
  void StripProxyHeaders();

  std::string method;
  std::string uri;
  HttpRequestHeaders headers;
  std::vector<char> body;
  bool expect_continue = false;
  bool http11 = true;
  bool keep_alive = false;

 private:
  size_t length_ = 0;
  std::unique_ptr<HttpChunkedDecoder> decoder_;
};

}  // namespace net
#endif  // NET_TOOLS_CMITM_CLIENT_REQUEST_H_
