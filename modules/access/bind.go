package access

import (
	"errors"
	"net"
	"net/netip"
)

type Mode string

const (
	Community    Mode = "community"
	Local        Mode = "local"
	Closed       Mode = "closed"
	Experimental Mode = "experimental"
	Production   Mode = "production"
)

func ValidateBind(mode Mode, address string) error {
	ip, err := netip.ParseAddr(address)
	if err != nil || ip.Zone() != "" || ip.IsUnspecified() || ip.IsMulticast() {
		return errors.New("bind must be an explicit permitted IP literal")
	}
	ip = ip.Unmap()
	switch mode {
	case Local, Community:
		if ip.IsLoopback() {
			return nil
		}
	case Closed, Experimental:
		if ip.IsLoopback() || ip.IsPrivate() {
			return nil
		}
	case Production:
		return errors.New("production mode is unavailable")
	}
	return errors.New("bind or mode not permitted")
}

func ValidateVPNInterface(address, interfaceName string, verified bool) error {
	ip, err := netip.ParseAddr(address)
	if err != nil {
		return errors.New("invalid VPN bind")
	}
	if ip.IsLoopback() {
		return nil
	} // Synthetic integration only, no claim of VPN authentication.
	if !verified || interfaceName == "" {
		return errors.New("closed private bind requires an operator-verified VPN interface")
	}
	iface, err := net.InterfaceByName(interfaceName)
	if err != nil || iface.Flags&net.FlagUp == 0 {
		return errors.New("VPN interface unavailable")
	}
	addresses, err := iface.Addrs()
	if err != nil {
		return errors.New("VPN interface address unavailable")
	}
	for _, address := range addresses {
		prefix, err := netip.ParsePrefix(address.String())
		if err == nil && prefix.Addr().Unmap() == ip.Unmap() {
			return nil
		}
	}
	return errors.New("bind address does not belong to selected VPN interface")
}
