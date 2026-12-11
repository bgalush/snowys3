package s3_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/bgalush/snowys3/internal/s3"
)

func TestParseNotificationConfigurationXML(t *testing.T) {
	t.Parallel()
	for _, emptyXML := range []string{
		`<NotificationConfiguration/>`,
		`<NotificationConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"></NotificationConfiguration>`,
	} {
		cfg, err := s3.ParseNotificationConfigurationXML(strings.NewReader(emptyXML))
		if err != nil || len(cfg.Rules) != 0 {
			t.Fatalf("parse empty XML %q = (%+v, %v), want empty", emptyXML, cfg.Rules, err)
		}
	}

	inputXML := `<NotificationConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <TopicConfiguration>
    <Id>uploads-rule</Id>
    <Topic>arn:snowy:webhook::ops-alerts</Topic>
    <Event>s3:ObjectCreated:*</Event>
    <Event>s3:ObjectRemoved:Delete</Event>
    <Filter><S3Key>
      <FilterRule><Name>Prefix</Name><Value>uploads/</Value></FilterRule>
      <FilterRule><Name>SUFFIX</Name><Value>.png</Value></FilterRule>
    </S3Key></Filter>
  </TopicConfiguration>
</NotificationConfiguration>`
	cfg, err := s3.ParseNotificationConfigurationXML(strings.NewReader(inputXML))
	if err != nil || len(cfg.Rules) != 1 {
		t.Fatalf("ParseNotificationConfigurationXML = (%+v, %v), want 1 rule", cfg, err)
	}
	r := cfg.Rules[0]
	if r.ID != "uploads-rule" || r.TargetName != "ops-alerts" || r.Prefix != "uploads/" || r.Suffix != ".png" || len(r.Events) != 2 {
		t.Fatalf("parsed rule = %+v", r)
	}

	invalidCases := []struct {
		name     string
		xmlBody  string
		wantCode string
	}{
		{"QueueConfiguration rejected", `<NotificationConfiguration><QueueConfiguration><Queue>arn:aws:sqs:us-east-1:123:q</Queue><Event>s3:ObjectCreated:*</Event></QueueConfiguration></NotificationConfiguration>`, "InvalidArgument"},
		{"CloudFunctionConfiguration rejected", `<NotificationConfiguration><CloudFunctionConfiguration><CloudFunction>arn:aws:lambda:us-east-1:123:function:f</CloudFunction><Event>s3:ObjectCreated:*</Event></CloudFunctionConfiguration></NotificationConfiguration>`, "InvalidArgument"},
		{"EventBridgeConfiguration rejected", `<NotificationConfiguration><EventBridgeConfiguration/></NotificationConfiguration>`, "InvalidArgument"},
		{"empty Topic ARN rejected", `<NotificationConfiguration><TopicConfiguration><Topic></Topic><Event>s3:ObjectCreated:*</Event></TopicConfiguration></NotificationConfiguration>`, "InvalidArgument"},
		{"non-snowy Topic ARN rejected", `<NotificationConfiguration><TopicConfiguration><Topic>arn:aws:sns:us-east-1:123:topic</Topic><Event>s3:ObjectCreated:*</Event></TopicConfiguration></NotificationConfiguration>`, "InvalidArgument"},
		{"unsupported event rejected", `<NotificationConfiguration><TopicConfiguration><Topic>arn:snowy:webhook::ops</Topic><Event>s3:ObjectRestore:Post</Event></TopicConfiguration></NotificationConfiguration>`, "InvalidArgument"},
		{"unknown FilterRule name rejected", `<NotificationConfiguration><TopicConfiguration><Topic>arn:snowy:webhook::ops</Topic><Event>s3:ObjectCreated:*</Event><Filter><S3Key><FilterRule><Name>regex</Name><Value>.*</Value></FilterRule></S3Key></Filter></TopicConfiguration></NotificationConfiguration>`, "InvalidArgument"},
		{"duplicate prefix FilterRule rejected", `<NotificationConfiguration><TopicConfiguration><Topic>arn:snowy:webhook::ops</Topic><Event>s3:ObjectCreated:*</Event><Filter><S3Key><FilterRule><Name>prefix</Name><Value>a/</Value></FilterRule><FilterRule><Name>Prefix</Name><Value>b/</Value></FilterRule></S3Key></Filter></TopicConfiguration></NotificationConfiguration>`, "InvalidArgument"},
		{"duplicate suffix FilterRule rejected", `<NotificationConfiguration><TopicConfiguration><Topic>arn:snowy:webhook::ops</Topic><Event>s3:ObjectCreated:*</Event><Filter><S3Key><FilterRule><Name>suffix</Name><Value>.a</Value></FilterRule><FilterRule><Name>SUFFIX</Name><Value>.b</Value></FilterRule></S3Key></Filter></TopicConfiguration></NotificationConfiguration>`, "InvalidArgument"},
		{"unknown root child rejected", `<NotificationConfiguration><UnknownBlock/></NotificationConfiguration>`, "MalformedXML"},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := s3.ParseNotificationConfigurationXML(strings.NewReader(tc.xmlBody))
			assertS3MappedError(t, err, http.StatusBadRequest, tc.wantCode)
		})
	}
}
