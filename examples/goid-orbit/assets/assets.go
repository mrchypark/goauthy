// Package assets contains synthetic branding shared by the GOID/ORBIT example.
package assets

import _ "embed"

//go:embed goid-logo.png
var GOIDLogo []byte

//go:embed orbit-logo.png
var ORBITLogo []byte
