#include "licensekit.hpp"
#include <iostream>
#include <string>
int main() {
    std::string req; req.resize(131073);
    std::cin.read(req.data(),static_cast<std::streamsize>(req.size()));
    req.resize(static_cast<size_t>(std::cin.gcount()));
    if(std::cin.bad()||req.size()>131072) return 99;
    int code=licensekit::check(req); std::cout<<code<<'\n'; return code==LK_VALID?0:1;
}
