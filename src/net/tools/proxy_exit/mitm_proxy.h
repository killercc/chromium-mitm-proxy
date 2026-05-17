// Copyright 2024 chromium_proxy_exit authors. All rights reserved.
// Use of this source code is governed by a BSD-style license.

#ifndef NET_TOOLS_PROXY_EXIT_MITM_PROXY_H_
#define NET_TOOLS_PROXY_EXIT_MITM_PROXY_H_

#include <map>
#include <memory>
#include <string>

#include "base/memory/weak_ptr.h"
#include "net/socket/ssl_server_socket.h"
#include "net/traffic_annotation/network_traffic_annotation.h"
#include "third_party/boringssl/src/include/openssl/evp.h"

namespace net {

class NetLog;
class ServerSocket;
class StreamSocket;
class URLRequestContext;

class MitmProxy {
 public:
  MitmProxy(std::unique_ptr<ServerSocket> server_socket,
            const std::string& listen_user,
            const std::string& listen_pass,
            const std::string& cert_path,
            const std::string& key_path,
            bool insecure,
            URLRequestContext* default_context,
            NetLog* net_log,
            const NetworkTrafficAnnotationTag& traffic_annotation);
  ~MitmProxy();
  MitmProxy(const MitmProxy&) = delete;
  MitmProxy& operator=(const MitmProxy&) = delete;

  // Get context for a specific upstream proxy (cached).
  // Empty string = use default context (direct or global upstream).
  URLRequestContext* GetContextForUpstream(const std::string& upstream);

 private:
  class Connection;

  void DoAcceptLoop();
  void OnAcceptComplete(int result);
  void HandleAcceptResult(int result);
  void OnConnectionClosed(unsigned int id);
  bool LoadCert(const std::string& cert_path, const std::string& key_path);

  std::unique_ptr<ServerSocket> listen_socket_;
  std::string listen_user_;
  bool insecure_;
  URLRequestContext* default_context_;
  NetLog* net_log_;
  const NetworkTrafficAnnotationTag& traffic_annotation_;

  std::unique_ptr<SSLServerContext> ssl_context_;

  // Cached contexts per upstream proxy URL
  std::map<std::string, std::unique_ptr<URLRequestContext>> upstream_contexts_;

  unsigned int next_id_ = 0;
  std::unique_ptr<StreamSocket> accepted_socket_;
  std::map<unsigned int, std::unique_ptr<Connection>> connections_;

  base::WeakPtrFactory<MitmProxy> weak_ptr_factory_{this};
};

}  // namespace net
#endif  // NET_TOOLS_PROXY_EXIT_MITM_PROXY_H_
