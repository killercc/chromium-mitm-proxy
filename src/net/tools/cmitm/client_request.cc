// Copyright 2026 Chromium MITM Proxy authors. All rights reserved.

#include "net/tools/cmitm/client_request.h"

#include <algorithm>
#include <memory>
#include <utility>

#include "base/containers/span.h"
#include "base/strings/string_number_conversions.h"
#include "base/strings/string_split.h"
#include "base/strings/string_util.h"
#include "net/base/url_util.h"
#include "net/http/http_chunked_decoder.h"
#include "net/http/http_util.h"

namespace net {

ClientRequest::ClientRequest() = default;
ClientRequest::~ClientRequest() = default;
ClientRequest::ClientRequest(ClientRequest&&) = default;
ClientRequest& ClientRequest::operator=(ClientRequest&&) = default;

int ClientRequest::ParseHead(std::string_view head,
                             bool tls,
                             std::string_view auth) {
  auto lines = base::SplitStringPieceUsingSubstr(
      head, "\r\n", base::KEEP_WHITESPACE, base::SPLIT_WANT_ALL);
  if (lines.empty() || lines.size() > 257)
    return 400;
  auto parts = base::SplitStringPiece(lines[0], " ", base::KEEP_WHITESPACE,
                                      base::SPLIT_WANT_ALL);
  if (parts.size() != 3 || !HttpUtil::IsToken(parts[0]) || parts[1].empty() ||
      !HttpUtil::IsValidHeaderValue(parts[1]) ||
      (parts[2] != "HTTP/1.1" && parts[2] != "HTTP/1.0"))
    return 400;
  method = parts[0];
  uri = parts[1];
  http11 = parts[2] == "HTTP/1.1";

  for (size_t i = 1; i < lines.size(); ++i) {
    auto line = lines[i];
    auto colon = line.find(':');
    if (colon == std::string_view::npos)
      return 400;
    auto key = line.substr(0, colon);
    auto value = HttpUtil::TrimLWS(line.substr(colon + 1));
    if (!HttpUtil::IsValidHeaderName(key) ||
        !HttpUtil::IsValidHeaderValue(value))
      return 400;
    if (auto previous = headers.GetHeader(key)) {
      if (base::EqualsCaseInsensitiveASCII(key, "Content-Length") ||
          base::EqualsCaseInsensitiveASCII(key, "Transfer-Encoding") ||
          base::EqualsCaseInsensitiveASCII(key, "Host") ||
          base::EqualsCaseInsensitiveASCII(key, "Proxy-Authorization") ||
          base::EqualsCaseInsensitiveASCII(key, "X-Upstream"))
        return 400;
      *previous +=
          base::EqualsCaseInsensitiveASCII(key, "Cookie") ? "; " : ", ";
      previous->append(value);
      headers.SetHeader(key, std::move(*previous));
    } else {
      headers.SetHeader(key, value);
    }
  }

  if (!tls && !auth.empty() &&
      headers.GetHeaderView("Proxy-Authorization") != auth)
    return 407;

  keep_alive = http11;
  for (auto name : {"Connection", "Proxy-Connection"}) {
    if (auto connection = headers.GetHeaderView(name)) {
      for (auto token :
           base::SplitStringPiece(*connection, ",", base::TRIM_WHITESPACE,
                                  base::SPLIT_WANT_NONEMPTY)) {
        if (base::EqualsCaseInsensitiveASCII(token, "close"))
          keep_alive = false;
      }
    }
  }
  const auto length = headers.GetHeaderView("Content-Length");
  const auto transfer = headers.GetHeaderView("Transfer-Encoding");
  if (transfer) {
    if (length || !http11 ||
        !base::EqualsCaseInsensitiveASCII(*transfer, "chunked"))
      return 400;
    decoder_ = std::make_unique<HttpChunkedDecoder>();
  } else if (length) {
    if (length->empty() || !base::ContainsOnlyChars(*length, "0123456789") ||
        !base::StringToSizeT(*length, &length_))
      return 400;
    if (length_ > kMaxBodySize)
      return 413;
  }

  if (method == "CONNECT") {
    std::string host;
    int port;
    if (tls || !complete() || !ParseHostAndPort(uri, &host, &port) ||
        host.empty() || port < 1 ||
        uri.find_first_of("/?#@\\") != std::string::npos)
      return 400;
  }

  if (auto expect = headers.GetHeaderView("Expect")) {
    if (!base::EqualsCaseInsensitiveASCII(*expect, "100-continue"))
      return 417;
    expect_continue = !complete();
  }
  return 0;
}

bool ClientRequest::complete() const {
  return decoder_ ? decoder_->reached_eof() : body.size() == length_;
}

int ClientRequest::ReadBody(std::string& input, size_t budget) {
  size_t count;
  if (decoder_) {
    int decoded = decoder_->FilterBuf(base::as_writable_byte_span(input));
    if (decoded < 0)
      return 400;
    count = decoded;
    if (count > kMaxBodySize - body.size())
      return 413;
    // FilterBuf moves pipelined bytes directly after the decoded payload.
    input.resize(count + decoder_->bytes_after_eof());
  } else {
    count = std::min(input.size(), length_ - body.size());
  }
  const size_t needed = body.size() + count;
  if (needed > budget)
    return 503;
  if (needed > body.capacity()) {
    // Bound the allocation, including unused vector capacity. Known lengths
    // need at most one allocation. Chunked requests grow as data arrives.
    size_t capacity =
        decoder_ ? std::max(needed, body.capacity() * 2) : length_;
    body.reserve(std::min({capacity, budget, kMaxBodySize}));
  }
  body.insert(body.end(), input.begin(), input.begin() + count);
  input.erase(0, count);
  return 0;
}

void ClientRequest::StripProxyHeaders() {
  if (auto connection = headers.GetHeader("Connection")) {
    for (auto key :
         base::SplitStringPiece(*connection, ",", base::TRIM_WHITESPACE,
                                base::SPLIT_WANT_NONEMPTY))
      headers.RemoveHeader(key);
  }
  // Chromium generates Host, framing and compression headers for the new hop.
  for (auto key :
       {"Connection", "Proxy-Authorization", "Proxy-Connection", "Keep-Alive",
        "Transfer-Encoding", "Content-Length", "Expect", "Trailer", "TE",
        "Upgrade", "Accept-Encoding", "Host", "X-Upstream"})
    headers.RemoveHeader(key);
}

}  // namespace net
