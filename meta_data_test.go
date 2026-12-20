package gokeepasslib

import (
	"encoding/xml"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/tobischo/gokeepasslib/v3/wrappers"
)

func TestNewMetaData(t *testing.T) {
	cases := []struct {
		title            string
		options          []MetaDataOption
		expectedMetaData *MetaData
	}{
		{
			title: "without options",
			expectedMetaData: &MetaData{
				MasterKeyChangeRec:     -1,
				MasterKeyChangeForce:   -1,
				EntryTemplatesGroup:    ZeroUUIDText,
				LastSelectedGroup:      ZeroUUIDText,
				LastTopVisibleGroup:    ZeroUUIDText,
				HistoryMaxItems:        10,
				HistoryMaxSize:         6291456, // 6 MB
				MaintenanceHistoryDays: 365,
			},
		},
		{
			title: "with multiple options",
			options: []MetaDataOption{
				WithMetaDataFormattedTime(false),
				func(md *MetaData) {
					md.MaintenanceHistoryDays = 123
				},
			},
			expectedMetaData: &MetaData{
				MasterKeyChangeRec:     -1,
				MasterKeyChangeForce:   -1,
				EntryTemplatesGroup:    ZeroUUIDText,
				LastSelectedGroup:      ZeroUUIDText,
				LastTopVisibleGroup:    ZeroUUIDText,
				HistoryMaxItems:        10,
				HistoryMaxSize:         6291456, // 6 MB
				MaintenanceHistoryDays: 123,
			},
		},
		{
			title: "with custom icon",
			options: []MetaDataOption{
				func(md *MetaData) {
					md.CustomIcons = []CustomIcon{
						{
							UUID: UUID{
								0xde, 0xad, 0xbe, 0xef,
								0xc0, 0xff, 0xee, 0xde,
								0xed, 0x01, 0x23, 0x45,
								0x67, 0x89, 0xab, 0xcd,
							},
							Data: encodedIcon,
						},
						{
							UUID: UUID{
								0xdd, 0xad, 0xbe, 0xef,
								0xc0, 0xff, 0xee, 0xde,
								0xed, 0x01, 0x23, 0x45,
								0x67, 0x89, 0xab, 0xcd,
							},
							Data: encodedIcon,
						},
					}
				},
			},
			expectedMetaData: &MetaData{
				MasterKeyChangeRec:     -1,
				MasterKeyChangeForce:   -1,
				EntryTemplatesGroup:    ZeroUUIDText,
				LastSelectedGroup:      ZeroUUIDText,
				LastTopVisibleGroup:    ZeroUUIDText,
				HistoryMaxItems:        10,
				HistoryMaxSize:         6291456, // 6 MB
				MaintenanceHistoryDays: 365,
				CustomIcons: []CustomIcon{
					{
						UUID: UUID{
							0xde, 0xad, 0xbe, 0xef,
							0xc0, 0xff, 0xee, 0xde,
							0xed, 0x01, 0x23, 0x45,
							0x67, 0x89, 0xab, 0xcd,
						},
						Data: encodedIcon2,
					},
					{
						UUID: UUID{
							0xdd, 0xad, 0xbe, 0xef,
							0xc0, 0xff, 0xee, 0xde,
							0xed, 0x01, 0x23, 0x45,
							0x67, 0x89, 0xab, 0xcd,
						},
						Data: encodedIcon2,
					},
				},
			},
		},
	}

	for _, c := range cases {
		t.Run(c.title, func(t *testing.T) {
			metaData := NewMetaData(c.options...)

			c.expectedMetaData.SettingsChanged = metaData.SettingsChanged
			c.expectedMetaData.MasterKeyChanged = metaData.MasterKeyChanged

			if !reflect.DeepEqual(metaData, c.expectedMetaData) {
				t.Errorf(
					"Did not receive expected MetaData %+v, received %+v",
					c.expectedMetaData,
					metaData,
				)
			}
		})
	}
}

func TestMetaDataSetKdbxFormatVersion(t *testing.T) {
	cases := []struct {
		title                  string
		formattedInitValue     bool
		version                formatVersion
		expectedFormattedValue bool
	}{
		{
			title:                  "initialized as v3, changed to v4",
			formattedInitValue:     true,
			version:                formatVersion40,
			expectedFormattedValue: false,
		},
		{
			title:                  "initialized as v4, changed to v3",
			formattedInitValue:     false,
			version:                formatVersion31,
			expectedFormattedValue: true,
		},
		{
			title:                  "initialized as v3, not changed",
			formattedInitValue:     true,
			version:                formatVersion31,
			expectedFormattedValue: true,
		},
		{
			title:                  "initialized as v4, not changed",
			formattedInitValue:     false,
			version:                formatVersion40,
			expectedFormattedValue: false,
		},
	}

	for _, c := range cases {
		t.Run(c.title, func(t *testing.T) {
			md := &MetaData{
				DatabaseNameChanged: &wrappers.TimeWrapper{
					Time:      time.Now(),
					Formatted: c.formattedInitValue,
				},
				DatabaseDescriptionChanged: &wrappers.TimeWrapper{
					Time:      time.Now(),
					Formatted: c.formattedInitValue,
				},
				DefaultUserNameChanged: &wrappers.TimeWrapper{
					Time:      time.Now(),
					Formatted: c.formattedInitValue,
				},
				MasterKeyChanged: &wrappers.TimeWrapper{
					Time:      time.Now(),
					Formatted: c.formattedInitValue,
				},
				RecycleBinChanged: &wrappers.TimeWrapper{
					Time:      time.Now(),
					Formatted: c.formattedInitValue,
				},
				EntryTemplatesGroupChanged: &wrappers.TimeWrapper{
					Time:      time.Now(),
					Formatted: c.formattedInitValue,
				},
			}

			md.setKdbxFormatVersion(c.version)

			if md.DatabaseNameChanged.Formatted != c.expectedFormattedValue {
				t.Errorf("Failed to set DatabaseNameChanged formatted value accordingly")
			}
			if md.DatabaseDescriptionChanged.Formatted != c.expectedFormattedValue {
				t.Errorf("Failed to set DatabaseDescriptionChanged formatted value accordingly")
			}
			if md.DefaultUserNameChanged.Formatted != c.expectedFormattedValue {
				t.Errorf("Failed to set DefaultUserNameChanged formatted value accordingly")
			}
			if md.MasterKeyChanged.Formatted != c.expectedFormattedValue {
				t.Errorf("Failed to set MasterKeyChanged formatted value accordingly")
			}
			if md.RecycleBinChanged.Formatted != c.expectedFormattedValue {
				t.Errorf("Failed to set RecycleBinChanged formatted value accordingly")
			}
			if md.EntryTemplatesGroupChanged.Formatted != c.expectedFormattedValue {
				t.Errorf("Failed to set EntryTemplatesGroupChanged formatted value accordingly")
			}
		})
	}
}

func TestMetaDataMasterKeyChangeForceOnce(t *testing.T) {
	t.Run("omitted when unset", func(t *testing.T) {
		data, err := xml.Marshal(NewMetaData())
		if err != nil {
			t.Fatalf("Failed to marshal meta data: %v", err)
		}

		if strings.Contains(string(data), "MasterKeyChangeForceOnce") {
			t.Errorf("Expected MasterKeyChangeForceOnce to be omitted, got %s", data)
		}
	})

	t.Run("round trip when set", func(t *testing.T) {
		md := NewMetaData()
		forceOnce := wrappers.NewBoolWrapper(true)
		md.MasterKeyChangeForceOnce = &forceOnce

		data, err := xml.Marshal(md)
		if err != nil {
			t.Fatalf("Failed to marshal meta data: %v", err)
		}

		expected := "<MasterKeyChangeForceOnce>True</MasterKeyChangeForceOnce>"
		if !strings.Contains(string(data), expected) {
			t.Errorf("Expected MasterKeyChangeForceOnce to be written, got %s", data)
		}

		var decoded MetaData
		if err := xml.Unmarshal(data, &decoded); err != nil {
			t.Fatalf("Failed to unmarshal meta data: %v", err)
		}

		forceOnceDecoded := decoded.MasterKeyChangeForceOnce
		if forceOnceDecoded == nil || !forceOnceDecoded.Bool {
			t.Errorf("Expected MasterKeyChangeForceOnce to be true, got %v", forceOnceDecoded)
		}
	})
}
