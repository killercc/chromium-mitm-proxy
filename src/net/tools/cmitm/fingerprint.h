// Copyright 2026 Chromium MITM Proxy authors.

#ifndef NET_TOOLS_CMITM_FINGERPRINT_H_
#define NET_TOOLS_CMITM_FINGERPRINT_H_

#include <cstdint>
#include <optional>
#include <string_view>
#include <vector>

#include "net/base/request_priority.h"

namespace base {
class Value;
}

namespace net {
struct HttpNetworkSessionParams;
class URLRequestContextBuilder;

// Connection settings shared by every outbound context, including X-Upstream.
class FingerprintOptions {
 public:
  bool Set(std::string_view protocol, const base::Value& value, bool from_cli);
  RequestPriority request_priority() const { return h2_.request_priority; }
  void Apply(URLRequestContextBuilder& builder,
             HttpNetworkSessionParams& params) const;

 private:
  struct Ja3 {
    std::vector<uint16_t> groups;
    bool prefer_aes_256 = false;
    bool tls13_only = false;

    bool Update(std::string_view name, const base::Value& value);
  } ja3_;

  struct H2 {
    int header_table_size = 65536;
    std::optional<int> max_concurrent_streams = 1000;
    int initial_window_size = 6 * 1024 * 1024;
    int max_header_list_size = 262144;
    int connection_window = 15 * 1024 * 1024;
    bool grease = true;
    bool end_stream_data = false;
    RequestPriority request_priority = MAXIMUM_PRIORITY;

    bool Update(std::string_view name, const base::Value& value);
  } h2_;
};

}  // namespace net

#endif  // NET_TOOLS_CMITM_FINGERPRINT_H_
