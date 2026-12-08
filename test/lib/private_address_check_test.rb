require "test_helper"

class PrivateAddressCheckTest < ActiveSupport::TestCase
  # internal_host? — DNS-free checks on IP literals and known hostnames
  test "flags loopback, private, and link-local IP literals as internal" do
    %w[
      127.0.0.1
      10.0.0.1
      172.16.5.5
      192.168.1.1
      169.254.169.254
      0.0.0.0
      ::1
    ].each do |host|
      assert PrivateAddressCheck.internal_host?(host), "expected #{host} to be internal"
    end
  end

  test "flags localhost-style hostnames as internal" do
    assert PrivateAddressCheck.internal_host?("localhost")
    assert PrivateAddressCheck.internal_host?("foo.localhost")
    assert PrivateAddressCheck.internal_host?("metadata.google.internal")
    assert PrivateAddressCheck.internal_host?("")
  end

  test "does not flag public IP literals as internal" do
    refute PrivateAddressCheck.internal_host?("8.8.8.8")
    refute PrivateAddressCheck.internal_host?("1.1.1.1")
  end

  # None of these is private in IPAddr's sense, but none is on the public
  # internet either. 100.64.0.0/10 is carrier-grade NAT, and also Tailscale's
  # range: 100.100.100.100 is its DNS server, reachable from any tailnet node.
  test "flags shared, reserved and multicast IPv4 literals as internal" do
    %w[
      100.64.0.1
      100.100.100.100
      100.127.255.254
      0.1.2.3
      192.0.0.8
      198.18.0.1
      198.19.255.255
      224.0.0.1
      239.255.255.250
      240.0.0.1
      255.255.255.255
    ].each do |host|
      assert PrivateAddressCheck.internal_host?(host), "expected #{host} to be internal"
    end
  end

  # An IPv6 address can carry an IPv4 one, and a packet to it is delivered to
  # that IPv4 address: by the host itself, a NAT64 gateway or a 6to4 relay.
  test "flags IPv6 literals that carry an internal IPv4 address" do
    %w[
      ::127.0.0.1
      ::ffff:100.100.100.100
      64:ff9b::127.0.0.1
      64:ff9b::10.0.0.1
      64:ff9b::169.254.169.254
      2002:7f00:1::1
      2002:a9fe:a9fe::1
      ff02::1
    ].each do |host|
      assert PrivateAddressCheck.internal_host?(host), "expected #{host} to be internal"
    end
  end

  # An IPv6-only network reaches IPv4-only sites through NAT64, so its DNS
  # answers with 64:ff9b:: addresses: those of public hosts must still pass.
  test "does not flag IPv6 literals that carry a public IPv4 address" do
    %w[::ffff:8.8.8.8 64:ff9b::8.8.8.8 2606:4700:4700::1111].each do |host|
      refute PrivateAddressCheck.internal_host?(host), "expected #{host} to be public"
    end
  end

  # IPAddr doesn't read these, so they looked like hostnames. getaddrinfo,
  # which Net::HTTP uses when handed a hostname, reads every one as 127.0.0.1.
  test "flags numeric spellings of loopback as internal" do
    %w[2130706433 0x7f000001 017700000001 127.1 0177.0.0.1].each do |host|
      assert PrivateAddressCheck.internal_host?(host), "expected #{host} to be internal"
    end
  end

  test "public_addresses reads a numeric spelling as the address it spells" do
    PrivateAddressCheck.stub(:internal_host?, false) do
      assert_nil PrivateAddressCheck.public_addresses("2130706433")
    end
    assert_equal [IPAddr.new("8.8.8.8")], PrivateAddressCheck.public_addresses("134744072")
  end

  # public_addresses on IP literals (no DNS needed) exercises the same
  # address classification used after resolution.
  test "public_addresses classifies IP literals" do
    assert_nil PrivateAddressCheck.public_addresses("169.254.169.254")
    assert_nil PrivateAddressCheck.public_addresses("127.0.0.1")
    assert_equal [IPAddr.new("8.8.8.8")], PrivateAddressCheck.public_addresses("8.8.8.8")
  end

  test "public_addresses refuses a host that resolves to an internal address" do
    PrivateAddressCheck.stub(:addresses, [IPAddr.new("203.0.113.10"), IPAddr.new("10.0.0.5")]) do
      assert_nil PrivateAddressCheck.public_addresses("rp.example.com")
    end
  end

  test "public_addresses doesn't look up a hostname that is internal by name" do
    PrivateAddressCheck.stub(:addresses, ->(_) { flunk "looked up localhost" }) do
      assert_nil PrivateAddressCheck.public_addresses("localhost")
    end
  end
end
