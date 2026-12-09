package s3

import (
	"encoding/xml"
	"fmt"
	"io"
	"strings"

	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/webhook"
)

// NotificationConfigurationXML is the canonical S3 XML document for
// GetBucketNotificationConfiguration and PutBucketNotificationConfiguration (?notification).
type NotificationConfigurationXML struct {
	XMLName             xml.Name                `xml:"NotificationConfiguration"`
	XMLNS               string                  `xml:"xmlns,attr,omitempty"`
	TopicConfigurations []TopicConfigurationXML `xml:"TopicConfiguration,omitempty"`
}

// TopicConfigurationXML represents a single <TopicConfiguration> entry.
type TopicConfigurationXML struct {
	ID     string                 `xml:"Id,omitempty"`
	Topic  string                 `xml:"Topic"`
	Events []string               `xml:"Event"`
	Filter *NotificationFilterXML `xml:"Filter,omitempty"`
}

// NotificationFilterXML represents <Filter>.
type NotificationFilterXML struct {
	S3Key *NotificationS3KeyFilterXML `xml:"S3Key,omitempty"`
}

// NotificationS3KeyFilterXML represents <S3Key>.
type NotificationS3KeyFilterXML struct {
	FilterRules []NotificationFilterRuleXML `xml:"FilterRule"`
}

// NotificationFilterRuleXML represents <FilterRule>.
type NotificationFilterRuleXML struct {
	Name  string `xml:"Name"`
	Value string `xml:"Value"`
}

type notificationConfigDecodeXML struct {
	XMLName                     xml.Name               `xml:"NotificationConfiguration"`
	TopicConfigurations         []topicConfigDecodeXML `xml:"TopicConfiguration"`
	QueueConfigurations         []extraXMLElement      `xml:"QueueConfiguration"`
	CloudFunctionConfigurations []extraXMLElement      `xml:"CloudFunctionConfiguration"`
	EventBridgeConfigurations   []extraXMLElement      `xml:"EventBridgeConfiguration"`
	Extra                       []extraXMLElement      `xml:",any"`
	CharData                    string                 `xml:",chardata"`
}

type topicConfigDecodeXML struct {
	ID       []string                      `xml:"Id"`
	Topic    []string                      `xml:"Topic"`
	Events   []string                      `xml:"Event"`
	Filters  []notificationFilterDecodeXML `xml:"Filter"`
	Extra    []extraXMLElement             `xml:",any"`
	CharData string                        `xml:",chardata"`
}

type notificationFilterDecodeXML struct {
	S3Key    []notificationS3KeyDecodeXML `xml:"S3Key"`
	Extra    []extraXMLElement            `xml:",any"`
	CharData string                       `xml:",chardata"`
}

type notificationS3KeyDecodeXML struct {
	FilterRules []notificationFilterRuleDecodeXML `xml:"FilterRule"`
	Extra       []extraXMLElement                 `xml:",any"`
	CharData    string                            `xml:",chardata"`
}

type notificationFilterRuleDecodeXML struct {
	Name     []string          `xml:"Name"`
	Value    []string          `xml:"Value"`
	Extra    []extraXMLElement `xml:",any"`
	CharData string            `xml:",chardata"`
}

// ParseNotificationConfigurationXML parses and validates a PutBucketNotificationConfiguration
// XML body into a normalized storage.NotificationConfig.
func ParseNotificationConfigurationXML(r io.Reader) (storage.NotificationConfig, error) {
	var doc notificationConfigDecodeXML
	if err := DecodeXML(r, MaxConfigXMLBytes, "NotificationConfiguration", &doc); err != nil {
		return storage.NotificationConfig{}, err
	}
	if len(doc.Extra) > 0 || strings.TrimSpace(doc.CharData) != "" {
		return storage.NotificationConfig{}, malformedXMLError("NotificationConfiguration contains unsupported XML content.")
	}
	if len(doc.QueueConfigurations) > 0 {
		return storage.NotificationConfig{}, invalidArgError("QueueConfiguration is not supported; use TopicConfiguration with arn:snowy:webhook::<name>.")
	}
	if len(doc.CloudFunctionConfigurations) > 0 {
		return storage.NotificationConfig{}, invalidArgError("CloudFunctionConfiguration is not supported; use TopicConfiguration with arn:snowy:webhook::<name>.")
	}
	if len(doc.EventBridgeConfigurations) > 0 {
		return storage.NotificationConfig{}, invalidArgError("EventBridgeConfiguration is not supported; use TopicConfiguration with arn:snowy:webhook::<name>.")
	}

	if len(doc.TopicConfigurations) == 0 {
		return storage.NotificationConfig{Rules: []storage.NotificationRule{}}, nil
	}

	rules := make([]storage.NotificationRule, 0, len(doc.TopicConfigurations))
	for _, tc := range doc.TopicConfigurations {
		rule, err := parseTopicConfigurationXML(tc)
		if err != nil {
			return storage.NotificationConfig{}, err
		}
		rules = append(rules, rule)
	}
	return storage.NormalizeAndValidateNotificationConfig(storage.NotificationConfig{Rules: rules})
}

func parseTopicConfigurationXML(tc topicConfigDecodeXML) (storage.NotificationRule, error) {
	if len(tc.Extra) > 0 || strings.TrimSpace(tc.CharData) != "" || len(tc.ID) > 1 || len(tc.Topic) > 1 || len(tc.Filters) > 1 {
		return storage.NotificationRule{}, ErrMalformedXML
	}
	if len(tc.Topic) == 0 {
		return storage.NotificationRule{}, invalidArgError("TopicConfiguration requires a Topic ARN (arn:snowy:webhook::<name>).")
	}
	targetName, ok := webhook.ParseTargetARN(strings.TrimSpace(tc.Topic[0]))
	if !ok {
		return storage.NotificationRule{}, invalidArgError(fmt.Sprintf("Invalid Topic ARN %q; expected arn:snowy:webhook::<name>.", tc.Topic[0]))
	}
	if len(tc.Events) == 0 {
		return storage.NotificationRule{}, invalidArgError("TopicConfiguration requires at least one Event element.")
	}

	var id string
	if len(tc.ID) == 1 {
		id = strings.TrimSpace(tc.ID[0])
	}

	var prefix, suffix string
	if len(tc.Filters) == 1 {
		var err error
		prefix, suffix, err = parseNotificationFilterXML(tc.Filters[0])
		if err != nil {
			return storage.NotificationRule{}, err
		}
	}

	return storage.NotificationRule{
		ID:         id,
		TargetName: targetName,
		Events:     tc.Events,
		Prefix:     prefix,
		Suffix:     suffix,
	}, nil
}

func parseNotificationFilterXML(f notificationFilterDecodeXML) (prefix, suffix string, err error) {
	if len(f.Extra) > 0 || strings.TrimSpace(f.CharData) != "" || len(f.S3Key) > 1 {
		return "", "", ErrMalformedXML
	}
	if len(f.S3Key) == 0 {
		return "", "", nil
	}
	s3k := f.S3Key[0]
	if len(s3k.Extra) > 0 || strings.TrimSpace(s3k.CharData) != "" {
		return "", "", ErrMalformedXML
	}

	hasPrefix := false
	hasSuffix := false
	for _, fr := range s3k.FilterRules {
		if len(fr.Extra) > 0 || strings.TrimSpace(fr.CharData) != "" || len(fr.Name) != 1 || len(fr.Value) != 1 {
			return "", "", ErrMalformedXML
		}
		name := strings.TrimSpace(fr.Name[0])
		val := fr.Value[0]
		switch {
		case strings.EqualFold(name, "prefix"):
			if hasPrefix {
				return "", "", invalidArgError("Duplicate prefix FilterRule in S3Key filter.")
			}
			hasPrefix = true
			prefix = val
		case strings.EqualFold(name, "suffix"):
			if hasSuffix {
				return "", "", invalidArgError("Duplicate suffix FilterRule in S3Key filter.")
			}
			hasSuffix = true
			suffix = val
		default:
			return "", "", invalidArgError(fmt.Sprintf("Unsupported FilterRule Name %q; expected prefix or suffix.", name))
		}
	}
	return prefix, suffix, nil
}

// MarshalNotificationConfigurationXML marshals cfg into canonical S3
// GetBucketNotificationConfiguration XML prefixed with xml.Header.
func MarshalNotificationConfigurationXML(cfg storage.NotificationConfig) ([]byte, error) {
	doc := NotificationConfigurationXML{
		XMLNS: S3XMLNamespace,
	}
	if len(cfg.Rules) > 0 {
		topics := make([]TopicConfigurationXML, 0, len(cfg.Rules))
		for _, r := range cfg.Rules {
			tc := TopicConfigurationXML{
				ID:     r.ID,
				Topic:  webhook.TargetARN(r.TargetName),
				Events: r.Events,
			}
			if r.Prefix != "" || r.Suffix != "" {
				var frs []NotificationFilterRuleXML
				if r.Prefix != "" {
					frs = append(frs, NotificationFilterRuleXML{Name: "prefix", Value: r.Prefix})
				}
				if r.Suffix != "" {
					frs = append(frs, NotificationFilterRuleXML{Name: "suffix", Value: r.Suffix})
				}
				tc.Filter = &NotificationFilterXML{
					S3Key: &NotificationS3KeyFilterXML{FilterRules: frs},
				}
			}
			topics = append(topics, tc)
		}
		doc.TopicConfigurations = topics
	}
	return MarshalXML(doc)
}
