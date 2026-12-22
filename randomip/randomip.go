package randomip

import (
	"crypto/rand"
	"fmt"
	"net"

	"github.com/pkg/errors"
	iputil "github.com/projectdiscovery/utils/ip"
	randint "github.com/projectdiscovery/utils/rand"
)

const (
	maxIterations = 255
)

func GetRandomIPWithCidr(cidrs ...string) (net.IP, error) {
	if len(cidrs) == 0 {
		return nil, fmt.Errorf("must specify at least one cidr")
	}
	// Every cidr is checked before one is drawn. Checking only the drawn one
	// made a typo in any of the others surface at random: the same call
	// succeeded or failed depending on the draw, and the error named whichever
	// cidr happened to come up.
	for _, cidr := range cidrs {
		if !iputil.IsCIDR(cidr) {
			return nil, fmt.Errorf("%s is not a valid cidr", cidr)
		}
	}

	i, err := randint.IntN(len(cidrs))
	if err != nil {
		return nil, err
	}
	cidr := cidrs[i]

	baseIp, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, err
	}

	switch {
	case ipnet.Mask[len(ipnet.Mask)-1] == 255:
		return baseIp, nil
	case len(ipnet.IP) == net.IPv4len:
		return getRandomIP(ipnet, net.IPv4len), nil
	case len(ipnet.IP) == net.IPv6len:
		return getRandomIP(ipnet, net.IPv6len), nil
	default:
		return nil, errors.New("invalid base ip")
	}
}

func getRandomIP(ipnet *net.IPNet, size int) net.IP {
	ip := ipnet.IP
	var iteration int

	for iteration < maxIterations {
		iteration++
		ones, _ := ipnet.Mask.Size()
		quotient := ones / 8
		remainder := ones % 8
		var r []byte
		switch size {
		case 4, 16:
			r = make([]byte, size)
		default:
			return ip
		}

		_, _ = rand.Read(r)

		for i := 0; i <= quotient; i++ {
			if i == quotient {
				shifted := byte(r[i]) >> remainder
				r[i] = ipnet.IP[i] + (^ipnet.IP[i] & shifted)
			} else {
				r[i] = ipnet.IP[i]
			}
		}

		ip = r

		if !ip.Equal(ipnet.IP) {
			break
		}
	}

	return ip
}
