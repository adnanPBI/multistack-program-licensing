#pragma once
#include "licensekit.h"
#include <functional>
#include <string>
#include <cstring>
#include <mutex>
namespace licensekit {
class Managed {
  std::mutex gate;
  std::function<std::string(const std::string&)> effect;
  static size_t call(void* p,const uint8_t* data,size_t len,uint8_t* out,size_t cap) noexcept {
    try { auto& self=*static_cast<Managed*>(p);auto r=self.effect(std::string(reinterpret_cast<const char*>(data),len));if(r.size()>cap)return 0;std::memcpy(out,r.data(),r.size());return r.size(); } catch (...) {return 0;}
  }
public:
  explicit Managed(std::function<std::string(const std::string&)> e):effect(std::move(e)){}
  int32_t execute(const std::string& command){std::lock_guard<std::mutex> l(gate);if(lk_managed_version()!=1)return LK_INTERNAL;return lk_managed_execute(reinterpret_cast<const uint8_t*>(command.data()),command.size(),call,this);}
};
}
