package vpn

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"strings"
)

// DecodedInviteInfo contains parsed details from an invite code, short code, or raw IP.
type DecodedInviteInfo struct {
	RoomName   string
	Password   string
	Primary    string
	Candidates []string
}

// ParseInviteCode decodes NX-... invite tokens, short room codes (NX-ROOM#pass), raw IP[:port], or plain room names.
func ParseInviteCode(code string) DecodedInviteInfo {
	code = strings.TrimSpace(code)
	if code == "" {
		return DecodedInviteInfo{}
	}

	if strings.HasPrefix(code, "NX-") {
		raw := strings.TrimPrefix(code, "NX-")
		decoded, err := base64.RawURLEncoding.DecodeString(raw)
		if err == nil {
			var payload RoomInvitePayload
			if jsonErr := json.Unmarshal(decoded, &payload); jsonErr == nil && len(payload.Endpoints) > 0 {
				return DecodedInviteInfo{
					RoomName:   payload.Room,
					Password:   payload.Pass,
					Primary:    payload.Endpoints[0],
					Candidates: payload.Endpoints,
				}
			}
			str := string(decoded)
			if LooksLikeIP(str) {
				if !strings.Contains(str, ":") {
					str = fmt.Sprintf("%s:51820", str)
				}
				return DecodedInviteInfo{
					Primary:    str,
					Candidates: []string{str},
				}
			}
		}

		// Human short code, e.g. NX-PRUEBA or NX-SALA#1234
		shortRoom := raw
		var pass string
		if strings.Contains(shortRoom, "#") {
			parts := strings.SplitN(shortRoom, "#", 2)
			shortRoom = parts[0]
			pass = parts[1]
		}
		shortRoom = strings.ReplaceAll(shortRoom, "-", " ")
		return DecodedInviteInfo{
			RoomName: shortRoom,
			Password: pass,
		}
	}

	if LooksLikeIP(code) {
		if !strings.Contains(code, ":") {
			code = fmt.Sprintf("%s:51820", code)
		}
		return DecodedInviteInfo{
			Primary:    code,
			Candidates: []string{code},
		}
	}

	roomName := code
	var pass string
	if strings.Contains(roomName, "#") {
		parts := strings.SplitN(roomName, "#", 2)
		roomName = parts[0]
		pass = parts[1]
	}
	return DecodedInviteInfo{
		RoomName: roomName,
		Password: pass,
	}
}

// LooksLikeIP returns true if s parses as an IPv4/IPv6 address or ip:port pair.
func LooksLikeIP(s string) bool {
	host := s
	if strings.Contains(s, ":") {
		h, _, err := net.SplitHostPort(s)
		if err == nil {
			host = h
		}
	}
	return net.ParseIP(host) != nil
}
