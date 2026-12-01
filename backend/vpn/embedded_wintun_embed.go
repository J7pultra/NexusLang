//go:build !noembedwintun

package vpn

import _ "embed"

//go:embed wintun.dll
var embeddedWintunDLL []byte

func getEmbeddedWintunDLL() []byte {
	return embeddedWintunDLL
}
