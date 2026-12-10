package main

import (
	"crypto/tls"
	"fmt"
)

type tlsKEX uint8

const (
	tlsKEXAuto tlsKEX = iota
	tlsKEXECDHE
	tlsKEXMLKEM
)

const tlsKEXHelp = "QUIC TLS key exchange: auto (Go defaults), ecdhe (classical only), mlkem (require X25519MLKEM768)"

func parseTLSKEX(value string) (tlsKEX, error) {
	switch value {
	case "auto":
		return tlsKEXAuto, nil
	case "ecdhe":
		return tlsKEXECDHE, nil
	case "mlkem":
		return tlsKEXMLKEM, nil
	default:
		return tlsKEXAuto, fmt.Errorf("invalid --tls-kex %q: expected auto, ecdhe, or mlkem", value)
	}
}

func (mode tlsKEX) curves() []tls.CurveID {
	switch mode {
	case tlsKEXECDHE:
		return []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}
	case tlsKEXMLKEM:
		return []tls.CurveID{tls.X25519MLKEM768}
	default:
		return nil
	}
}
