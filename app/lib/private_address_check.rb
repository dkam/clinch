require "ipaddr"
require "resolv"
require "socket"

# SSRF guard for outbound requests to admin-configured URLs (currently the OIDC
# backchannel logout endpoint). Blocks hosts that are, or resolve to, private,
# loopback, link-local (incl. the cloud metadata address 169.254.169.254) or
# otherwise non-public address space.
module PrivateAddressCheck
  module_function

  # Hostnames that are internal by definition and must never be dialled.
  BLOCKED_HOSTNAMES = %w[localhost metadata.google.internal].freeze

  # Address space that isn't on the public internet (IANA's special-purpose
  # registries), so no endpoint we post to has any business in it.
  INTERNAL_RANGES = [
    "0.0.0.0/8",      # "this network"
    "10.0.0.0/8",     # private
    "100.64.0.0/10",  # carrier-grade NAT; also Tailscale, whose DNS is 100.100.100.100
    "127.0.0.0/8",    # loopback
    "169.254.0.0/16", # link-local, home of the cloud metadata service
    "172.16.0.0/12",  # private
    "192.0.0.0/24",   # IETF protocol assignments
    "192.168.0.0/16", # private
    "198.18.0.0/15",  # benchmarking
    "224.0.0.0/4",    # multicast
    "240.0.0.0/4",    # reserved, up to the broadcast address 255.255.255.255
    "::/96",          # unspecified, loopback, and the deprecated IPv4-compatible ::127.0.0.1
    "2002::/16",      # 6to4, deprecated; carries an IPv4 address and needs a relay
    "fc00::/7",       # unique local
    "fe80::/10",      # link-local
    "ff00::/8"        # multicast
  ].map { |range| IPAddr.new(range) }.freeze

  # IPv6 prefixes whose last 32 bits are an IPv4 address that a packet is
  # delivered to: by the host itself for IPv4-mapped addresses, and by a NAT64
  # gateway for its prefix, which DNS64 hands out on IPv6-only networks. That
  # IPv4 address is the one to judge.
  IPV4_CARRYING_RANGES = ["::ffff:0:0/96", "64:ff9b::/96"].map { |range| IPAddr.new(range) }.freeze

  # Fast, DNS-free check: catches IP literals and well-known internal hostnames.
  # Suitable for model validation (deterministic, immediate admin feedback).
  def internal_host?(host)
    host = host.to_s.downcase
    return true if host.blank?
    return true if BLOCKED_HOSTNAMES.include?(host)
    return true if host.end_with?(".localhost")

    ip = parse_ip(host)
    ip ? internal_ip?(ip) : false
  end

  # Authoritative check for request time: the addresses to dial for `host`, or
  # nil if it is, or resolves to, anything internal. That also defeats a public
  # hostname pointed at an internal IP. Dial one of these rather than the
  # hostname, which would be resolved again and could get a different answer
  # (CLN-18). Empty when the host doesn't resolve.
  def public_addresses(host)
    return nil if internal_host?(host)

    resolved = addresses(host)
    resolved unless resolved.any? { |ip| internal_ip?(ip) }
  end

  def addresses(host)
    ip = parse_ip(host)
    return [ip] if ip

    Resolv.getaddresses(host.to_s).filter_map { |a| parse_ip(a) }
  rescue
    # Resolution failure: no addresses, so nothing a caller can dial.
    []
  end

  def internal_ip?(ip)
    if ip.ipv6? && IPV4_CARRYING_RANGES.any? { |range| range.include?(ip) }
      ip = IPAddr.new(ip.to_i & 0xffff_ffff, Socket::AF_INET)
    end

    INTERNAL_RANGES.any? { |range| range.include?(ip) }
  end

  # An IP address, read as getaddrinfo reads it when Net::HTTP is handed a
  # hostname. IPAddr alone doesn't read the old numeric spellings, so
  # 2130706433, 0x7f000001, 017700000001 and 127.1 would pass for hostnames,
  # yet each of them dials 127.0.0.1. AI_NUMERICHOST keeps DNS out of it.
  def parse_ip(str)
    IPAddr.new(str.to_s)
  rescue IPAddr::Error
    parse_numeric_ip(str)
  end

  def parse_numeric_ip(str)
    numeric = Addrinfo.getaddrinfo(str.to_s, nil, nil, :STREAM, nil, Socket::AI_NUMERICHOST).first
    IPAddr.new(numeric.ip_address) if numeric
  rescue SocketError, IPAddr::Error
    nil
  end
end
