package gokeepasslib

import (
	"bytes"
	"encoding/xml"
	"errors"
	"strings"
	"testing"

	w "github.com/tobischo/gokeepasslib/v3/wrappers"
)

func unknownElement(name, inner string) UnknownElement {
	return UnknownElement{XMLName: xml.Name{Local: name}, InnerXML: inner}
}

func TestUnknownElementsRoundTrip(t *testing.T) {
	db := NewDatabase(WithDatabaseKDBXVersion40())
	db.Credentials = NewPasswordCredentials(password)
	db.Content.Meta.Unknown = []UnknownElement{unknownElement("FutureMeta", "m")}
	db.Content.Root.Unknown = []UnknownElement{unknownElement("FutureRoot", "r")}

	group := &db.Content.Root.Groups[0]
	group.Unknown = []UnknownElement{unknownElement("FutureGroup", "<Name>x</Name>")}

	// The unknown element comes before a protected value, which must
	// still unlock correctly
	entry := &group.Entries[0]
	entry.Unknown = []UnknownElement{unknownElement("FutureEntry", "<A>1</A>")}
	entry.Values = append(entry.Values, ValueData{
		Key:   "Password",
		Value: V{Content: password, Protected: w.NewBoolWrapper(true)},
	})

	decoded := encodeAndDecode(t, db)

	checkUnknown(t, "meta", decoded.Content.Meta.Unknown, "FutureMeta", "m")
	checkUnknown(t, "root", decoded.Content.Root.Unknown, "FutureRoot", "r")
	decodedGroup := decoded.Content.Root.Groups[0]
	checkUnknown(t, "group", decodedGroup.Unknown, "FutureGroup", "<Name>x</Name>")
	if decodedGroup.Name != group.Name {
		t.Errorf("Expected group name %q, received %q", group.Name, decodedGroup.Name)
	}

	decodedEntry := decodedGroup.Entries[0]
	checkUnknown(t, "entry", decodedEntry.Unknown, "FutureEntry", "<A>1</A>")
	if pw := decodedEntry.GetPassword(); pw != password {
		t.Errorf("Failed to decode the password, received '%s'", pw)
	}
}

func TestUnknownElementWithProtectedValue(t *testing.T) {
	data := "<Entry><Future><Value Protected=\"True\">x</Value></Future></Entry>"

	var entry Entry
	err := xml.Unmarshal([]byte(data), &entry)
	if !errors.Is(err, ErrProtectedUnknownElement) {
		t.Fatalf("Expected ErrProtectedUnknownElement, received %v", err)
	}
}

func encodeAndDecode(t *testing.T, db *Database) *Database {
	t.Helper()

	if err := db.LockProtectedEntries(); err != nil {
		t.Fatalf("Failed to lock protected entries: %s", err)
	}

	var buffer bytes.Buffer
	if err := NewEncoder(&buffer).Encode(db); err != nil {
		t.Fatalf("Failed to encode database: %s", err)
	}

	decoded := NewDatabase()
	decoded.Credentials = NewPasswordCredentials(password)
	if err := NewDecoder(&buffer).Decode(decoded); err != nil {
		t.Fatalf("Failed to decode database: %s", err)
	}

	if err := decoded.UnlockProtectedEntries(); err != nil {
		t.Fatalf("Failed to unlock protected entries: %s", err)
	}

	return decoded
}

func checkUnknown(t *testing.T, where string, got []UnknownElement, name, inner string) {
	t.Helper()

	if len(got) != 1 || got[0].XMLName.Local != name || strings.TrimSpace(got[0].InnerXML) != inner {
		t.Errorf("Expected unknown element %s in %s, received %+v", name, where, got)
	}
}
