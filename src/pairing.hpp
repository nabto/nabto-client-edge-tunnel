#pragma once
#include <nabto_client.hpp>
#include <string>
#include <memory>
#include <set>

// mdnsSubtype is the mDNS subtype the local scan looks for: "tcptunnel" for
// tcp tunnel devices, "udptunnel" for udp tunnel devices (experimental).
bool interactive_pair(std::shared_ptr<nabto::client::Context> Context, const std::string& mdnsSubtype = "tcptunnel");
bool string_pair(std::shared_ptr<nabto::client::Context> Context, const std::string& pairString);
bool direct_pair(std::shared_ptr<nabto::client::Context> Context, const std::string& host);


