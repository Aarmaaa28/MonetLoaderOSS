#pragma once
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace monethook {
namespace detail {
  enum class hook_result {
    hook_is_dummy,
    already_hooked,
    not_hooked,
    backend_error,
    success
  };
  hook_result hook(void* symbol, void* replace, void** trampoline);
  hook_result unhook(void* symbol);
}

// --- Loaded libraries ---

namespace library_map {
  struct segment {
    std::uintptr_t start;
    std::uintptr_t end;
    bool r;
    bool x;
  };

  struct entry {
    std::uintptr_t start;
    std::uintptr_t end;
    std::vector<segment> segments;
  };

  [[nodiscard]] inline std::unordered_map<std::string, entry>& get()
  {
    static std::unordered_map<std::string, entry> map;
    return map;
  }

  void snapshot();
}

// --- Pattern scanning ---

namespace scanner {
  enum class result {
    library_not_found,
    match_not_found,
    success
  };

  [[nodiscard]] std::pair<result, std::uintptr_t> pattern_scan(std::uintptr_t start, std::uintptr_t end, std::string_view pattern);
  [[nodiscard]] inline std::pair<result, std::uintptr_t> pattern_scan(const std::string& library, std::string_view pattern)
  {
    auto lib = monethook::library_map::get().find(library);
    if (lib == monethook::library_map::get().end())
      return { monethook::scanner::result::library_not_found, 0 };

    for (const auto& i : lib->second.segments) {
      if (!i.r || !i.x)
        continue;

      auto res = pattern_scan(i.start, i.end, pattern);
      if (res.first == monethook::scanner::result::success) {
        return res;
      }
    }

    return { monethook::scanner::result::match_not_found, 0 };
  }
}

// --- Hook management ---

template <typename... T>
class hook;

template <typename R, typename... Args>
class hook<R(Args...)> {
  public:
  using result = monethook::detail::hook_result;
  using func_ptr = R (*)(Args...);


  hook()
      : address_(0)
      , replace_(nullptr)
      , trampoline_(0)
  {
  }
  hook(std::uintptr_t address, func_ptr replace)
      : address_(address)
      , replace_(replace)
      , trampoline_(0)
  {
  }
  hook(hook&& from) noexcept
      : hooked_(from.hooked_)
      , address_(from.address_)
      , replace_(from.replace_)
      , trampoline_(from.trampoline_)
  {
    from.hooked_ = false;
    from.address_ = 0;
    from.replace_ = nullptr;
    from.trampoline_ = nullptr;
  }

  hook& operator=(hook&& from) noexcept
  {
    if (this == &from) return *this;
    if (hooked_) {
      restore();
      if (hooked_) return *this;
    }

    hooked_ = from.hooked_;
    address_ = from.address_;
    replace_ = from.replace_;
    trampoline_ = from.trampoline_;

    from.hooked_ = false;
    from.address_ = 0;
    from.replace_ = nullptr;
    from.trampoline_ = nullptr;

    return *this;
  }

  // Hooks can be moved but not copied.

  hook(const hook&) = delete;
  hook& operator=(const hook&) = delete;


  result apply()
  {
    if (address_ == 0)
      return result::hook_is_dummy;
    if (replace_ == nullptr)
      return result::backend_error;
    if (hooked_)
      return result::already_hooked;

    auto res = monethook::detail::hook(reinterpret_cast<void*>(address_), reinterpret_cast<void*>(replace_), reinterpret_cast<void**>(&trampoline_));
    if (res == result::success)
      hooked_ = true;

    return res;
  }

  result restore()
  {
    if (!hooked_)
      return result::not_hooked;

    auto res = monethook::detail::unhook(reinterpret_cast<void*>(address_));
    if (res == result::success)
      hooked_ = false;

    return res;
  }

  bool applied()
  {
    return hooked_;
  }

  R operator()(Args... args)
  {
    return trampoline_(std::forward<Args>(args)...);
  }

  private:
  bool hooked_ = false;
  std::uintptr_t address_;
  func_ptr replace_;
  func_ptr trampoline_;
};

}
