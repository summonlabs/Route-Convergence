#pragma once

#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>

#include "rc/limits.hpp"
#include "rc/protocol.hpp"

namespace rc {

// Outcome of a bounded protocol read.  A peer that sends a partial frame cannot
// pin a session forever: the read fails with an explicit structured status.
// Platform support: Windows 1.0.0.
enum class ReceiveStatus : std::uint32_t {
  OK = 0,
  TIMEOUT = 1,
  CLOSED = 2,
  FAILURE = 3,
};

[[nodiscard]] std::string_view to_string(ReceiveStatus status) noexcept;

// A budget or deadline of this value never expires.
inline constexpr std::uint32_t kUnlimitedMs = 0xFFFFFFFFu;

class TcpConnection {
 public:
  TcpConnection();
  ~TcpConnection();
  TcpConnection(TcpConnection&& other) noexcept;
  TcpConnection& operator=(TcpConnection&& other) noexcept;
  TcpConnection(const TcpConnection&) = delete;
  TcpConnection& operator=(const TcpConnection&) = delete;

  [[nodiscard]] bool valid() const noexcept;
  [[nodiscard]] bool send_all(std::span<const std::uint8_t> bytes, std::string& error);
  [[nodiscard]] ReceiveStatus receive_exactly(std::span<std::uint8_t> out,
                                              std::uint32_t deadline_ms, std::string& error);
  // Waits until the peer has sent something or the connection has ended; nothing is
  // consumed.  Both are OK: the next receive tells them apart.
  [[nodiscard]] ReceiveStatus wait_for_data(std::uint32_t deadline_ms, std::string& error);
  // Bounds every later send: a peer that never reads cannot block the sender for
  // ever.
  void set_send_budget(std::uint32_t budget_ms);
  // Ends the sending direction and takes in what the peer still sends until it
  // closes, for at most `budget_ms`.  Closing with unread bytes would reset the
  // connection, and the peer would lose the last answer.
  void finish(std::uint32_t budget_ms);
  // Cancels a blocking read or send from another thread.  The socket itself is
  // released by close(), which waits until no other thread uses it any more.
  void shutdown();
  void close();
  [[nodiscard]] std::uint16_t local_port() const;
  [[nodiscard]] std::uint16_t remote_port() const;

 private:
  struct Impl;
  std::shared_ptr<Impl> impl_;
  friend class TcpListener;
  friend std::optional<TcpConnection> connect_loopback(std::uint16_t port, std::string& error);
};

class TcpListener {
 public:
  TcpListener();
  ~TcpListener();
  TcpListener(TcpListener&& other) noexcept;
  TcpListener& operator=(TcpListener&& other) noexcept;
  TcpListener(const TcpListener&) = delete;
  TcpListener& operator=(const TcpListener&) = delete;

  // Binds to the loopback interface.  Port 0 selects an ephemeral port, which is
  // what every test and example uses: Route Convergence never relies on a fixed
  // port.
  [[nodiscard]] static std::optional<TcpListener> bind_loopback(std::uint16_t port,
                                                               std::string& error);
  [[nodiscard]] bool valid() const noexcept;
  [[nodiscard]] std::uint16_t port() const;
  // Accepts one connection.  A finite deadline makes the accept loop able to
  // observe a stop request without closing a socket another thread is using;
  // the default is effectively unbounded.
  [[nodiscard]] std::optional<TcpConnection> accept(std::string& error,
                                                    std::uint32_t deadline_ms = kUnlimitedMs);
  // Also ends an accept that another thread is waiting in.
  void close();

 private:
  struct Impl;
  std::shared_ptr<Impl> impl_;
};

[[nodiscard]] std::optional<TcpConnection> connect_loopback(std::uint16_t port,
                                                           std::string& error);

// Framed transport helpers.  read_frame reads exactly one frame using the
// declared frame length, rejects an over-long or malformed header before
// allocating anything, and fails with PEER_TIMEOUT when the peer stops mid-frame.
// deadline_ms bounds the whole frame, header and payload together.
[[nodiscard]] WireDefect read_frame(TcpConnection& connection, const ConvergenceLimits& limits,
                                    std::uint32_t deadline_ms, Envelope& out, std::string& error);
[[nodiscard]] bool write_frame(TcpConnection& connection, const Envelope& envelope,
                               const ConvergenceLimits& limits, std::string& error);

}  // namespace rc
