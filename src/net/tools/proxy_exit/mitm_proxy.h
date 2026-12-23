// Copyright 2024 chromium_proxy_exit authors. All rights reserved.
// Use of this source code is governed by a BSD-style license.

#ifndef NET_TOOLS_PROXY_EXIT_MITM_PROXY_H_
#define NET_TOOLS_PROXY_EXIT_MITM_PROXY_H_

#include <map>
#include <memory>
#include <string>

#include "base/containers/lru_cache.h"
#include "base/memory/weak_ptr.h"
#include "base/timer/timer.h"
#include "base/types/expected.h"
#include "net/socket/ssl_server_socket.h"
#include "net/traffic_annotation/network_traffic_annotation.h"
#include "third_party/boringssl/src/include/openssl/evp.h"

namespace net {

struct ProxyOptions;
class NetLog;
class ServerSocket;
class StreamSocket;
class URLRequestContext;

class MitmProxy {
 public:
  MitmProxy(std::unique_ptr<ServerSocket> server_socket,
            const ProxyOptions& options,
            URLRequestContext* default_context,
            NetLog* net_log,
            const NetworkTrafficAnnotationTag& traffic_annotation);
  ~MitmProxy();
  bool Start();
  MitmProxy(const MitmProxy&) = delete;
  MitmProxy& operator=(const MitmProxy&) = delete;

 private:
  class Connection;

  base::expected<URLRequestContext*, int> GetContextForUpstream(
      const std::string& upstream);
  void LogStats();
  void DoAcceptLoop();
  void OnAcceptComplete(int result);
  void RemoveConnection(unsigned int id);
  void OnConnectionClosed(unsigned int id);
  bool LoadCert(const std::string& cert_path,
                const std::string& key_path,
                SSLServerCredential& cred);

  std::unique_ptr<ServerSocket> listen_socket_;
  std::string listen_user_;
  const ProxyOptions& options_;
  URLRequestContext* default_context_;
  NetLog* net_log_;
  const NetworkTrafficAnnotationTag& traffic_annotation_;

  std::unique_ptr<SSLServerContext> ssl_context_;

  // Evict manually: destroying a context with live requests is invalid.
  using ContextCache =
      base::LRUCache<std::string, std::unique_ptr<URLRequestContext>>;
  ContextCache upstream_contexts_{ContextCache::NO_AUTO_EVICT};

  size_t upload_bytes_ = 0;
  uint64_t requests_ = 0;
  uint64_t failures_ = 0;
  uint64_t timeouts_ = 0;
  base::TimeDelta elapsed_;
  base::RepeatingTimer stats_timer_;

  unsigned int next_id_ = 0;
  std::unique_ptr<StreamSocket> accepted_socket_;
  std::map<unsigned int, std::unique_ptr<Connection>> connections_;

  base::WeakPtrFactory<MitmProxy> weak_ptr_factory_{this};
};

}  // namespace net
#endif  // NET_TOOLS_PROXY_EXIT_MITM_PROXY_H_
