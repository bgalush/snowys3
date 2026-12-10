package s3

import (
	"bytes"
	"net/http"
	"strings"
	"testing"

	"github.com/bgalush/snowys3/internal/storage"
)

func TestNotificationConfigurationXMLRoundTripAndValidation(t *testing.T) {
	t.Parallel()
	// Empty NotificationConfiguration clears rules.
	for _, emptyXML := range []string{
		`<NotificationConfiguration/>`,
		`<NotificationConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"></NotificationConfiguration>`,
	} {
		cfg, err := ParseNotificationConfigurationXML(strings.NewReader(emptyXML))
		if err != nil {
			t.Fatalf("parse empty XML %q: %v", emptyXML, err)
		}
		if len(cfg.Rules) != 0 {
			t.Fatalf("empty XML rules = %+v, want empty", cfg.Rules)
		}
	}

	// Case-insensitive Prefix/Suffix FilterRule names + multiple events + round-trip.
	inputXML := `<?xml version="1.0" encoding="UTF-8"?>
<NotificationConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <TopicConfiguration>
    <Id>uploads-rule</Id>
    <Topic>arn:snowy:webhook::ops-alerts</Topic>
    <Event>s3:ObjectCreated:*</Event>
    <Event>s3:ObjectRemoved:Delete</Event>
    <Filter>
      <S3Key>
        <FilterRule>
          <Name>Prefix</Name>
          <Value>uploads/</Value>
        </FilterRule>
        <FilterRule>
          <Name>SUFFIX</Name>
          <Value>.png</Value>
        </FilterRule>
      </S3Key>
    </Filter>
  </TopicConfiguration>
</NotificationConfiguration>`

	cfg, err := ParseNotificationConfigurationXML(strings.NewReader(inputXML))
	if err != nil {
		t.Fatalf("ParseNotificationConfigurationXML: %v", err)
	}
	if len(cfg.Rules) != 1 {
		t.Fatalf("len(Rules) = %d, want 1", len(cfg.Rules))
	}
	r := cfg.Rules[0]
	if r.ID != "uploads-rule" || r.TargetName != "ops-alerts" || r.Prefix != "uploads/" || r.Suffix != ".png" || len(r.Events) != 2 {
		t.Fatalf("parsed rule = %+v", r)
	}

	marshaled, err := MarshalNotificationConfigurationXML(cfg)
	if err != nil {
		t.Fatalf("MarshalNotificationConfigurationXML: %v", err)
	}
	roundTripped, err := ParseNotificationConfigurationXML(bytes.NewReader(marshaled))
	if err != nil {
		t.Fatalf("round-trip parse: %v\nXML:\n%s", err, string(marshaled))
	}
	if len(roundTripped.Rules) != 1 || roundTripped.Rules[0].TargetName != "ops-alerts" || roundTripped.Rules[0].Prefix != "uploads/" || roundTripped.Rules[0].Suffix != ".png" {
		t.Fatalf("round-trip mismatch: %+v", roundTripped)
	}

	// Empty marshal produces valid empty NotificationConfiguration.
	emptyOut, err := MarshalNotificationConfigurationXML(storage.NotificationConfig{})
	if err != nil {
		t.Fatalf("MarshalNotificationConfigurationXML(empty): %v", err)
	}
	if !strings.Contains(string(emptyOut), "<NotificationConfiguration") {
		t.Fatalf("unexpected empty XML: %s", string(emptyOut))
	}

	// Unsupported configuration types and invalid inputs return 400 InvalidArgument / MalformedXML.
	invalidCases := []struct {
		name     string
		xmlBody  string
		wantCode string
	}{
		{
			name:     "QueueConfiguration rejected",
			xmlBody:  `<NotificationConfiguration><QueueConfiguration><Queue>arn:aws:sqs:us-east-1:123:q</Queue><Event>s3:ObjectCreated:*</Event></QueueConfiguration></NotificationConfiguration>`,
			wantCode: "InvalidArgument",
		},
		{
			name:     "CloudFunctionConfiguration rejected",
			xmlBody:  `<NotificationConfiguration><CloudFunctionConfiguration><CloudFunction>arn:aws:lambda:us-east-1:123:function:f</CloudFunction><Event>s3:ObjectCreated:*</Event></CloudFunctionConfiguration></NotificationConfiguration>`,
			wantCode: "InvalidArgument",
		},
		{
			name:     "EventBridgeConfiguration rejected",
			xmlBody:  `<NotificationConfiguration><EventBridgeConfiguration/></NotificationConfiguration>`,
			wantCode: "InvalidArgument",
		},
		{
			name:     "non-snowy Topic ARN rejected",
			xmlBody:  `<NotificationConfiguration><TopicConfiguration><Topic>arn:aws:sns:us-east-1:123:topic</Topic><Event>s3:ObjectCreated:*</Event></TopicConfiguration></NotificationConfiguration>`,
			wantCode: "InvalidArgument",
		},
		{
			name:     "unsupported event rejected",
			xmlBody:  `<NotificationConfiguration><TopicConfiguration><Topic>arn:snowy:webhook::ops</Topic><Event>s3:ObjectRestore:Post</Event></TopicConfiguration></NotificationConfiguration>`,
			wantCode: "InvalidArgument",
		},
		{
			name:     "unknown FilterRule name rejected",
			xmlBody:  `<NotificationConfiguration><TopicConfiguration><Topic>arn:snowy:webhook::ops</Topic><Event>s3:ObjectCreated:*</Event><Filter><S3Key><FilterRule><Name>regex</Name><Value>.*</Value></FilterRule></S3Key></Filter></TopicConfiguration></NotificationConfiguration>`,
			wantCode: "InvalidArgument",
		},
		{
			name:     "duplicate prefix FilterRule rejected",
			xmlBody:  `<NotificationConfiguration><TopicConfiguration><Topic>arn:snowy:webhook::ops</Topic><Event>s3:ObjectCreated:*</Event><Filter><S3Key><FilterRule><Name>prefix</Name><Value>a/</Value></FilterRule><FilterRule><Name>Prefix</Name><Value>b/</Value></FilterRule></S3Key></Filter></TopicConfiguration></NotificationConfiguration>`,
			wantCode: "InvalidArgument",
		},
		{
			name:     "unknown root child rejected",
			xmlBody:  `<NotificationConfiguration><UnknownBlock/></NotificationConfiguration>`,
			wantCode: "MalformedXML",
		},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseNotificationConfigurationXML(strings.NewReader(tc.xmlBody))
			if err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
			apiErr := MapError(err)
			if apiErr.Status != http.StatusBadRequest || apiErr.Code != tc.wantCode {
				t.Fatalf("got (%d, %s), want (400, %s): %v", apiErr.Status, apiErr.Code, tc.wantCode, err)
			}
		})
	}
}
