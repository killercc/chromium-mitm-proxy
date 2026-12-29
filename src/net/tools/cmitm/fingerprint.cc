// Copyright 2026 Chromium MITM Proxy authors.

#include "net/tools/cmitm/fingerprint.h"

#include <algorithm>
#include <iostream>
#include <memory>
#include <utility>

#include "base/json/json_reader.h"
#include "base/values.h"
#include "net/http/http_network_session.h"
#include "net/ssl/ssl_config_service_defaults.h"
#include "net/url_request/url_request_context_builder.h"

namespace net {
namespace {

// Keep Chromium's default certificate, ECH and client-auth policies.
class FingerprintSSLConfigService final : public SSLConfigServiceDefaults {
 public:
  explicit FingerprintSSLConfigService(SSLContextConfig config)
      : config_(std::move(config)) {}

  SSLContextConfig GetSSLContextConfig() override { return config_; }

 private:
  const SSLContextConfig config_;
};

}  // namespace

bool FingerprintOptions::Ja3::Update(std::string_view name,
                                     const base::Value& value) {
  if (name == "prefer-aes-256" && value.is_bool()) {
    prefer_aes_256 = value.GetBool();
  } else if (name == "tls13-only" && value.is_bool()) {
    tls13_only = value.GetBool();
  } else if (name == "groups" && value.is_list()) {
    // Accept only permutations of the groups in this Chromium build.
    auto remaining = SSLContextConfig().GetSupportedGroups();
    if (value.GetList().size() != remaining.size())
      return false;
    groups.clear();
    for (const auto& item : value.GetList()) {
      if (!item.is_int())
        return false;
      auto it = std::ranges::find(remaining, item.GetInt());
      if (it == remaining.end())
        return false;
      groups.push_back(*it);
      remaining.erase(it);
    }
  } else {
    return false;
  }
  return true;
}

bool FingerprintOptions::H2::Update(std::string_view name,
                                    const base::Value& value) {
  if (name == "grease" && value.is_bool()) {
    grease = value.GetBool();
  } else if (name == "end-stream-data" && value.is_bool()) {
    end_stream_data = value.GetBool();
  } else if (name == "max-concurrent-streams" && value.is_none()) {
    max_concurrent_streams.reset();
  } else if (value.is_int() && value.GetInt() >= 0) {
    const int n = value.GetInt();
    // Bound decoder memory at the existing defaults. The connection window
    // can only grow from its protocol initial value via WINDOW_UPDATE.
    if (name == "header-table-size" && n <= 65536)
      header_table_size = n;
    else if (name == "max-concurrent-streams")
      max_concurrent_streams = n;
    else if (name == "initial-window-size" && n > 0)
      initial_window_size = n;
    else if (name == "max-header-list-size" && n > 0 && n <= 262144)
      max_header_list_size = n;
    else if (name == "request-priority" && n <= MAXIMUM_PRIORITY)
      request_priority = static_cast<RequestPriority>(n);
    else if (name == "connection-window" && n >= 65535)
      connection_window = n;
    else
      return false;
  } else {
    return false;
  }
  return true;
}

bool FingerprintOptions::Set(std::string_view protocol,
                             const base::Value& value,
                             bool from_cli) {
  const bool tls = protocol == "ja3";
  std::optional<base::DictValue> parsed;
  if (from_cli) {
    if (value.GetString() == "default") {
      if (tls)
        ja3_ = Ja3();
      else
        h2_ = H2();
      return true;
    }
    parsed =
        base::JSONReader::ReadDict(value.GetString(), base::JSON_PARSE_RFC);
    if (!parsed)
      return false;
  } else if (!value.is_dict()) {
    return false;
  }

  // Override individual fields so a CLI adjustment preserves other file values.
  for (const auto [name, item] : parsed ? *parsed : value.GetDict()) {
    if (!(tls ? ja3_.Update(name, item) : h2_.Update(name, item))) {
      std::cerr << "Invalid fingerprint field: " << protocol << "." << name
                << "\n";
      return false;
    }
  }
  return true;
}

void FingerprintOptions::Apply(URLRequestContextBuilder& builder,
                               HttpNetworkSessionParams& params) const {
  if (!ja3_.groups.empty() || ja3_.prefer_aes_256 || ja3_.tls13_only) {
    SSLContextConfig config;
    if (!ja3_.groups.empty()) {
      const auto shares = config.GetSupportedGroups(/*key_shares_only=*/true);
      auto& groups = config.supported_named_groups.emplace();
      for (uint16_t id : ja3_.groups) {
        groups.push_back(
            {.group_id = id,
             .send_key_share = std::ranges::find(shares, id) != shares.end()});
      }
    }
    config.tls13_cipher_prefer_aes_256 = ja3_.prefer_aes_256;
    if (ja3_.tls13_only)
      config.version_min = SSL_PROTOCOL_VERSION_TLS1_3;
    builder.set_ssl_config_service(
        std::make_unique<FingerprintSSLConfigService>(std::move(config)));
  }

  params.spdy_session_max_recv_window_size = h2_.connection_window;
  auto& settings = params.http2_settings;
  settings[spdy::SETTINGS_HEADER_TABLE_SIZE] = h2_.header_table_size;
  settings[spdy::SETTINGS_INITIAL_WINDOW_SIZE] = h2_.initial_window_size;
  if (h2_.max_concurrent_streams) {
    settings[spdy::SETTINGS_MAX_CONCURRENT_STREAMS] =
        *h2_.max_concurrent_streams;
  }
  settings[spdy::SETTINGS_MAX_HEADER_LIST_SIZE] = h2_.max_header_list_size;
  params.enable_http2_settings_grease = h2_.grease;
  params.http2_end_stream_with_data_frame = h2_.end_stream_data;
}

}  // namespace net
