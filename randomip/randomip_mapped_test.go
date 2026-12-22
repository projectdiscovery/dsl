package randomip

import (
	"net"
	"testing"
)

func TestGetRandomIPWithIPv4MappedIPv6CIDR(t *testing.T) {
	for _, cidr := range []string{
		"::ffff:192.0.2.0/120",
		"::ffff:192.0.2.0/96",
		"::ffff:192.0.2.1/128",
	} {
		_, ipnet, err := net.ParseCIDR(cidr)
		if err != nil {
			t.Fatal(err)
		}
		got, err := GetRandomIPWithCidr(cidr)
		if err != nil {
			t.Fatalf("GetRandomIPWithCidr(%q) unexpected error: %v", cidr, err)
		}
		if !ipnet.Contains(got) {
			t.Fatalf("GetRandomIPWithCidr(%q) = %s, outside %s", cidr, got, ipnet)
		}
	}
}
