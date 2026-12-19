package gokeepasslib

import (
	"encoding/xml"
	"errors"
	"strings"
)

// ErrProtectedUnknownElement is returned when an unknown element holds a
// protected value. Such a value would put the inner random stream out of
// order, so the decoder refuses it.
var ErrProtectedUnknownElement = errors.New("unknown element contains a protected value")

// UnknownElement is an XML element that the library does not model.
// The decoder keeps it verbatim. The encoder writes it back.
type UnknownElement struct {
	XMLName  xml.Name
	Attrs    []xml.Attr `xml:",any,attr"`
	InnerXML string     `xml:",innerxml"`
}

func decodeUnknownElement(d *xml.Decoder, start xml.StartElement) (UnknownElement, error) {
	var u UnknownElement
	if err := d.DecodeElement(&u, &start); err != nil {
		return u, err
	}
	if u.hasProtectedValue() {
		return u, ErrProtectedUnknownElement
	}
	return u, nil
}

func (u UnknownElement) hasProtectedValue() bool {
	for _, a := range u.Attrs {
		if a.Name.Local == "Protected" && strings.EqualFold(a.Value, "true") {
			return true
		}
	}
	inner := strings.ToLower(u.InnerXML)
	return strings.Contains(inner, `protected="true"`) || strings.Contains(inner, `protected='true'`)
}
