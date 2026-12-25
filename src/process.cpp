#include "rc/process.hpp"

#include <array>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#error "Route Convergence 1.0.0 implements local process supervision on Windows only."
#endif

namespace rc {
namespace {

// A backslash is literal unless backslashes stand directly before a quotation mark:
// those are doubled, so that a path ending in one does not swallow the closing mark.
[[nodiscard]] std::string quote_argument(const std::string& argument) {
  std::string out = "\"";
  std::size_t backslashes = 0;
  for (const char character : argument) {
    if (character == '\\') {
      ++backslashes;
      continue;
    }
    out.append(character == '"' ? (backslashes * 2) + 1 : backslashes, '\\');
    backslashes = 0;
    out += character;
  }
  out.append(backslashes * 2, '\\');
  out += '"';
  return out;
}

}  // namespace

struct LocalProcess::Impl {
  PROCESS_INFORMATION process{};
  HANDLE read_pipe = INVALID_HANDLE_VALUE;
  bool valid = false;
  bool exited = false;
  int exit_code = 0;
  std::string buffer;
  std::mutex mutex;
  std::mutex wait_mutex;

  Impl() = default;
  Impl(const Impl&) = delete;
  Impl& operator=(const Impl&) = delete;

  // Every handle created by spawn() is owned here, so no path can leak one: the
  // smart pointer that holds this object releases exactly what was created.
  ~Impl() {
    if (process.hProcess != nullptr && WaitForSingleObject(process.hProcess, 0) == WAIT_TIMEOUT) {
      TerminateProcess(process.hProcess, 1);
      WaitForSingleObject(process.hProcess, INFINITE);
    }
    valid = false;
    if (read_pipe != INVALID_HANDLE_VALUE) {
      CloseHandle(read_pipe);
      read_pipe = INVALID_HANDLE_VALUE;
    }
    if (process.hThread != nullptr) {
      CloseHandle(process.hThread);
      process.hThread = nullptr;
    }
    if (process.hProcess != nullptr) {
      CloseHandle(process.hProcess);
      process.hProcess = nullptr;
    }
  }
};

LocalProcess::LocalProcess() = default;

LocalProcess::~LocalProcess() = default;

LocalProcess::LocalProcess(LocalProcess&& other) noexcept : impl_(std::move(other.impl_)) {}

LocalProcess& LocalProcess::operator=(LocalProcess&& other) noexcept {
  if (this != &other) {
    // Assigning releases the previous child, whose handles the Impl destructor
    // closes after terminating it.
    impl_ = std::move(other.impl_);
  }
  return *this;
}

std::optional<LocalProcess> LocalProcess::spawn(const Options& options, std::string& error) {
  SECURITY_ATTRIBUTES attributes{};
  attributes.nLength = sizeof(attributes);
  attributes.bInheritHandle = TRUE;

  HANDLE read_pipe = INVALID_HANDLE_VALUE;
  HANDLE write_pipe = INVALID_HANDLE_VALUE;
  if (!CreatePipe(&read_pipe, &write_pipe, &attributes, 0)) {
    error = "output pipe could not be created";
    return std::nullopt;
  }
  SetHandleInformation(read_pipe, HANDLE_FLAG_INHERIT, 0);

  std::string command_line = quote_argument(options.executable);
  for (const std::string& argument : options.arguments) {
    command_line += ' ';
    command_line += quote_argument(argument);
  }

  // The child gets the standard input of this process, if there is one.
  HANDLE input = nullptr;
  if (!DuplicateHandle(GetCurrentProcess(), GetStdHandle(STD_INPUT_HANDLE), GetCurrentProcess(),
                       &input, 0, TRUE, DUPLICATE_SAME_ACCESS)) {
    input = nullptr;
  }

  STARTUPINFOEXA startup{};
  startup.StartupInfo.cb = sizeof(startup);
  startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
  startup.StartupInfo.hStdOutput = write_pipe;
  startup.StartupInfo.hStdError = write_pipe;
  startup.StartupInfo.hStdInput = input;

  // It inherits its own streams and nothing else.  The pipe of another child or a
  // socket of this process would otherwise stay open for as long as this child lives,
  // and its reader would never see the end.
  std::array<HANDLE, 2> inherited{write_pipe, input};
  const std::size_t inherited_bytes = (input == nullptr ? 1 : 2) * sizeof(HANDLE);
  SIZE_T attribute_bytes = 0;
  InitializeProcThreadAttributeList(nullptr, 1, 0, &attribute_bytes);
  std::vector<unsigned char> attribute_memory(attribute_bytes);
  startup.lpAttributeList =
      reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attribute_memory.data());
  const bool listed =
      InitializeProcThreadAttributeList(startup.lpAttributeList, 1, 0, &attribute_bytes) != FALSE;

  std::vector<char> mutable_command(command_line.begin(), command_line.end());
  mutable_command.push_back('\0');

  // The process handles are written straight into the object that owns them, so
  // there is no path on which a created handle is not owned by a destructor.
  auto impl = std::make_unique<LocalProcess::Impl>();
  const bool created =
      listed &&
      UpdateProcThreadAttribute(startup.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                                inherited.data(), inherited_bytes, nullptr, nullptr) != FALSE &&
      CreateProcessA(nullptr, mutable_command.data(), nullptr, nullptr, TRUE,
                     CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT, nullptr,
                     options.working_directory.empty() ? nullptr
                                                       : options.working_directory.c_str(),
                     &startup.StartupInfo, &impl->process) != FALSE;
  if (listed) {
    DeleteProcThreadAttributeList(startup.lpAttributeList);
  }
  CloseHandle(write_pipe);
  if (input != nullptr) {
    CloseHandle(input);
  }
  impl->read_pipe = read_pipe;
  if (!created) {
    error = "child process could not be created";
    return std::nullopt;
  }
  impl->valid = true;

  LocalProcess process;
  process.impl_ = std::move(impl);
  error.clear();
  return process;
}

bool LocalProcess::valid() const noexcept { return impl_ != nullptr && impl_->valid; }

std::uint64_t LocalProcess::pid() const noexcept {
  if (impl_ == nullptr) {
    return 0;
  }
  return static_cast<std::uint64_t>(impl_->process.dwProcessId);
}

bool LocalProcess::running() const {
  if (!valid()) {
    return false;
  }
  return WaitForSingleObject(impl_->process.hProcess, 0) == WAIT_TIMEOUT;
}

bool LocalProcess::read_line(std::string& line) {
  if (impl_ == nullptr) {
    return false;
  }
  const std::lock_guard<std::mutex> lock(impl_->mutex);
  for (;;) {
    const std::size_t position = impl_->buffer.find('\n');
    if (position != std::string::npos) {
      line = impl_->buffer.substr(0, position);
      if (!line.empty() && line.back() == '\r') {
        line.pop_back();
      }
      impl_->buffer.erase(0, position + 1);
      return true;
    }
    char chunk[512];
    DWORD read = 0;
    if (!ReadFile(impl_->read_pipe, chunk, sizeof(chunk), &read, nullptr) || read == 0) {
      if (!impl_->buffer.empty()) {
        line = impl_->buffer;
        impl_->buffer.clear();
        if (!line.empty() && line.back() == '\r') {
          line.pop_back();
        }
        return true;
      }
      return false;
    }
    impl_->buffer.append(chunk, read);
  }
}

std::string LocalProcess::read_until_exit() {
  std::string out;
  std::string line;
  while (read_line(line)) {
    if (!out.empty()) {
      out += '\n';
    }
    out += line;
  }
  return out;
}

int LocalProcess::wait_for_exit() {
  if (impl_ == nullptr || impl_->process.hProcess == nullptr) {
    return -1;
  }
  const std::lock_guard<std::mutex> lock(impl_->wait_mutex);
  if (!impl_->exited) {
    // The output is taken in while waiting, for a later read: a child that has filled
    // the pipe would never come to its end.
    while (WaitForSingleObject(impl_->process.hProcess, 10) == WAIT_TIMEOUT) {
      const std::unique_lock<std::mutex> reading(impl_->mutex, std::try_to_lock);
      DWORD available = 0;
      while (reading.owns_lock() &&
             PeekNamedPipe(impl_->read_pipe, nullptr, 0, nullptr, &available, nullptr) &&
             available > 0) {
        std::array<char, 4096> chunk{};
        DWORD read = 0;
        if (!ReadFile(impl_->read_pipe, chunk.data(), static_cast<DWORD>(chunk.size()), &read,
                      nullptr)) {
          break;
        }
        impl_->buffer.append(chunk.data(), read);
      }
    }
    DWORD code = 0;
    GetExitCodeProcess(impl_->process.hProcess, &code);
    impl_->exit_code = static_cast<int>(code);
    impl_->exited = true;
    impl_->valid = false;
  }
  return impl_->exit_code;
}

bool LocalProcess::terminate() {
  if (!valid()) {
    return false;
  }
  if (WaitForSingleObject(impl_->process.hProcess, 0) != WAIT_TIMEOUT) {
    return false;
  }
  const BOOL killed = TerminateProcess(impl_->process.hProcess, 1);
  WaitForSingleObject(impl_->process.hProcess, INFINITE);
  const std::lock_guard<std::mutex> lock(impl_->wait_mutex);
  impl_->exited = true;
  impl_->exit_code = 1;
  impl_->valid = false;
  return killed == TRUE;
}

}  // namespace rc
