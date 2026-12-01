//go:build noembedwintun

package vpn

func getEmbeddedWintunDLL() []byte {
	return nil
}
