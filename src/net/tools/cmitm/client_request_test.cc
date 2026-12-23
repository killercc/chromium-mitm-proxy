// Copyright 2026 Chromium MITM Proxy authors. All rights reserved.

#include "net/tools/cmitm/client_request.h"

#include <iostream>
#include <string>

#include "base/check.h"
#include "base/check_op.h"

namespace {

// Socket tests cannot control TCP segmentation. Exercise every split point,
// including between the CR and LF of a chunk delimiter and inside trailers.
void CheckSplits(const std::string& framing, const std::string& encoded) {
  const std::string next = "GET /second HTTP/1.1\r\nHost: localhost\r\n\r\n";
  for (size_t split = 0; split <= encoded.size(); ++split) {
    net::ClientRequest request;
    CHECK_EQ(request.ParseHead("POST / HTTP/1.1\r\n" + framing, true, ""), 0);
    std::string input = encoded.substr(0, split);
    CHECK_EQ(request.ReadBody(input, 1024), 0);
    CHECK(input.empty());
    CHECK_EQ(request.complete(), split == encoded.size());
    input = encoded.substr(split) + next;
    if (!request.complete())
      CHECK_EQ(request.ReadBody(input, 1024), 0);
    CHECK(request.complete());
    CHECK_EQ(input, next);
    CHECK_EQ(std::string(request.body.begin(), request.body.end()), "abcde");

    // Persistent connections must discard the previous body and decoder.
    request = net::ClientRequest();
    CHECK(request.body.empty());
    CHECK_EQ(request.ParseHead("POST /next HTTP/1.1\r\nContent-Length: 1",
                               true, ""),
             0);
    CHECK(!request.complete());
    input = "x";
    CHECK_EQ(request.ReadBody(input, 1), 0);
    CHECK(request.complete());
    CHECK(input.empty());
  }
}

void CheckHeaders() {
  net::ClientRequest request;
  CHECK_EQ(
      request.ParseHead(
          "GET http://localhost/ HTTP/1.1\r\nHost: localhost\r\n"
          "Proxy-Authorization: Basic dTpw\r\nConnection: X-Local, close\r\n"
          "X-Local: value\r\nX-Upstream: http://localhost:1080\r\n"
          "Cookie: a=b\r\nCookie: c=d",
          false, "Basic dTpw"),
      0);
  CHECK(!request.keep_alive);
  request.StripProxyHeaders();
  CHECK_EQ(request.headers.GetHeaderVector().size(), 1u);
  CHECK_EQ(request.headers.GetHeader("Cookie").value_or(""), "a=b; c=d");
}

void CheckErrors() {
  net::ClientRequest malformed;
  CHECK_EQ(malformed.ParseHead("POST / HTTP/1.1\r\nTransfer-Encoding: chunked",
                               true, ""),
           0);
  std::string data = "zzz\r\n";
  CHECK_EQ(malformed.ReadBody(data, 512), 400);
  net::ClientRequest limited;
  CHECK_EQ(limited.ParseHead("POST / HTTP/1.1\r\nContent-Length: 5", true, ""),
           0);
  data = "12345";
  CHECK_EQ(limited.ReadBody(data, 4), 503);
  CHECK(limited.body.empty());
  net::ClientRequest nested;
  CHECK_EQ(nested.ParseHead("CONNECT localhost:443 HTTP/1.1", true, ""), 400);
}

}  // namespace

int main() {
  CheckSplits("Content-Length: 5", "abcde");
  CheckSplits("Transfer-Encoding: chunked",
              "2;test=yes\r\nab\r\n3\r\ncde\r\n0\r\nX-Trailer: value\r\n\r\n");
  CheckHeaders();
  CheckErrors();
  std::cout << "Client request tests passed\n";
  return 0;
}
