package s3

import (
	"encoding/xml"
	"fmt"
	"io"
	"strings"

	"github.com/bgalush/snowys3/internal/storage"
)

// WebsiteConfigurationXML is the canonical S3 XML document for
// GetBucketWebsite and PutBucketWebsite (?website).
type WebsiteConfigurationXML struct {
	XMLName               xml.Name                 `xml:"WebsiteConfiguration"`
	XMLNS                 string                   `xml:"xmlns,attr"`
	IndexDocument         *WebsiteIndexDocumentXML `xml:"IndexDocument,omitempty"`
	ErrorDocument         *WebsiteErrorDocumentXML `xml:"ErrorDocument,omitempty"`
	RedirectAllRequestsTo *WebsiteRedirectAllXML   `xml:"RedirectAllRequestsTo,omitempty"`
	RoutingRules          *WebsiteRoutingRulesXML  `xml:"RoutingRules,omitempty"`
}

// WebsiteIndexDocumentXML represents <IndexDocument>.
type WebsiteIndexDocumentXML struct {
	Suffix string `xml:"Suffix"`
}

// WebsiteErrorDocumentXML represents <ErrorDocument>.
type WebsiteErrorDocumentXML struct {
	Key string `xml:"Key"`
}

// WebsiteRedirectAllXML represents <RedirectAllRequestsTo>.
type WebsiteRedirectAllXML struct {
	HostName string `xml:"HostName"`
	Protocol string `xml:"Protocol,omitempty"`
}

// WebsiteRoutingRulesXML represents <RoutingRules>.
type WebsiteRoutingRulesXML struct {
	Rules []WebsiteRoutingRuleXML `xml:"RoutingRule"`
}

// WebsiteRoutingRuleXML represents <RoutingRule>.
type WebsiteRoutingRuleXML struct {
	Condition *WebsiteRoutingRuleConditionXML `xml:"Condition,omitempty"`
	Redirect  WebsiteRoutingRuleRedirectXML   `xml:"Redirect"`
}

// WebsiteRoutingRuleConditionXML represents <Condition>.
type WebsiteRoutingRuleConditionXML struct {
	KeyPrefixEquals             string `xml:"KeyPrefixEquals,omitempty"`
	HttpErrorCodeReturnedEquals string `xml:"HttpErrorCodeReturnedEquals,omitempty"`
}

// WebsiteRoutingRuleRedirectXML represents <Redirect>.
type WebsiteRoutingRuleRedirectXML struct {
	Protocol             string  `xml:"Protocol,omitempty"`
	HostName             string  `xml:"HostName,omitempty"`
	ReplaceKeyPrefixWith *string `xml:"ReplaceKeyPrefixWith,omitempty"`
	ReplaceKeyWith       *string `xml:"ReplaceKeyWith,omitempty"`
	HttpRedirectCode     string  `xml:"HttpRedirectCode,omitempty"`
}

type websiteConfigDecodeXML struct {
	XMLName               xml.Name                       `xml:"WebsiteConfiguration"`
	IndexDocument         []websiteIndexDecodeXML        `xml:"IndexDocument"`
	ErrorDocument         []websiteErrorDecodeXML        `xml:"ErrorDocument"`
	RedirectAllRequestsTo []websiteRedirectAllDecodeXML  `xml:"RedirectAllRequestsTo"`
	RoutingRules          []websiteRoutingRulesDecodeXML `xml:"RoutingRules"`
	Extra                 []extraXMLElement              `xml:",any"`
	CharData              string                         `xml:",chardata"`
}

type websiteIndexDecodeXML struct {
	Suffix   []string          `xml:"Suffix"`
	Extra    []extraXMLElement `xml:",any"`
	CharData string            `xml:",chardata"`
}

type websiteErrorDecodeXML struct {
	Key      []string          `xml:"Key"`
	Extra    []extraXMLElement `xml:",any"`
	CharData string            `xml:",chardata"`
}

type websiteRedirectAllDecodeXML struct {
	HostName []string          `xml:"HostName"`
	Protocol []string          `xml:"Protocol"`
	Extra    []extraXMLElement `xml:",any"`
	CharData string            `xml:",chardata"`
}

type websiteRoutingRulesDecodeXML struct {
	Rules    []websiteRoutingRuleDecodeXML `xml:"RoutingRule"`
	Extra    []extraXMLElement             `xml:",any"`
	CharData string                        `xml:",chardata"`
}

type websiteRoutingRuleDecodeXML struct {
	Condition []websiteConditionDecodeXML `xml:"Condition"`
	Redirect  []websiteRedirectDecodeXML  `xml:"Redirect"`
	Extra     []extraXMLElement           `xml:",any"`
	CharData  string                      `xml:",chardata"`
}

type websiteConditionDecodeXML struct {
	KeyPrefixEquals             []string          `xml:"KeyPrefixEquals"`
	HttpErrorCodeReturnedEquals []string          `xml:"HttpErrorCodeReturnedEquals"`
	Extra                       []extraXMLElement `xml:",any"`
	CharData                    string            `xml:",chardata"`
}

type websiteRedirectDecodeXML struct {
	Protocol             []string          `xml:"Protocol"`
	HostName             []string          `xml:"HostName"`
	ReplaceKeyPrefixWith []string          `xml:"ReplaceKeyPrefixWith"`
	ReplaceKeyWith       []string          `xml:"ReplaceKeyWith"`
	HttpRedirectCode     []string          `xml:"HttpRedirectCode"`
	Extra                []extraXMLElement `xml:",any"`
	CharData             string            `xml:",chardata"`
}

// ParseWebsiteConfigurationXML reads and strictly validates an S3 PutBucketWebsite
// <WebsiteConfiguration> XML document bounded to MaxConfigXMLBytes (64 KiB).
func ParseWebsiteConfigurationXML(r io.Reader) (storage.WebsiteConfig, error) {
	var doc websiteConfigDecodeXML
	if err := DecodeXML(r, MaxConfigXMLBytes, "WebsiteConfiguration", &doc); err != nil {
		return storage.WebsiteConfig{}, err
	}
	if len(doc.Extra) > 0 || strings.TrimSpace(doc.CharData) != "" {
		return storage.WebsiteConfig{}, malformedXMLError("WebsiteConfiguration contains unsupported XML content.")
	}
	if len(doc.IndexDocument) > 1 || len(doc.ErrorDocument) > 1 || len(doc.RedirectAllRequestsTo) > 1 || len(doc.RoutingRules) > 1 {
		return storage.WebsiteConfig{}, malformedXMLError("WebsiteConfiguration contains duplicate elements.")
	}

	var cfg storage.WebsiteConfig

	if len(doc.IndexDocument) == 1 {
		idx := doc.IndexDocument[0]
		if len(idx.Extra) > 0 || strings.TrimSpace(idx.CharData) != "" || len(idx.Suffix) != 1 {
			return storage.WebsiteConfig{}, malformedXMLError("IndexDocument must contain exactly one Suffix element.")
		}
		cfg.IndexDocument = &storage.WebsiteIndexDocument{Suffix: idx.Suffix[0]}
	}

	if len(doc.ErrorDocument) == 1 {
		ed := doc.ErrorDocument[0]
		if len(ed.Extra) > 0 || strings.TrimSpace(ed.CharData) != "" || len(ed.Key) != 1 {
			return storage.WebsiteConfig{}, malformedXMLError("ErrorDocument must contain exactly one Key element.")
		}
		cfg.ErrorDocument = &storage.WebsiteErrorDocument{Key: ed.Key[0]}
	}

	if len(doc.RedirectAllRequestsTo) == 1 {
		ra := doc.RedirectAllRequestsTo[0]
		if len(ra.Extra) > 0 || strings.TrimSpace(ra.CharData) != "" || len(ra.HostName) != 1 || len(ra.Protocol) > 1 {
			return storage.WebsiteConfig{}, malformedXMLError("RedirectAllRequestsTo must contain HostName and at most one Protocol element.")
		}
		proto := ""
		if len(ra.Protocol) == 1 {
			proto = ra.Protocol[0]
		}
		cfg.RedirectAllRequestsTo = &storage.WebsiteRedirectAll{
			HostName: ra.HostName[0],
			Protocol: proto,
		}
	}

	if len(doc.RoutingRules) == 1 {
		rr := doc.RoutingRules[0]
		if len(rr.Extra) > 0 || strings.TrimSpace(rr.CharData) != "" {
			return storage.WebsiteConfig{}, malformedXMLError("RoutingRules contains unsupported XML content.")
		}
		if len(rr.Rules) == 0 {
			return storage.WebsiteConfig{}, malformedXMLError("RoutingRules must contain at least one RoutingRule element.")
		}
		if len(rr.Rules) > storage.MaxWebsiteRoutingRules {
			return storage.WebsiteConfig{}, invalidArgError(fmt.Sprintf("RoutingRules cannot contain more than %d rules.", storage.MaxWebsiteRoutingRules))
		}
		rules := make([]storage.WebsiteRoutingRule, 0, len(rr.Rules))
		for _, rawRule := range rr.Rules {
			parsedRule, err := parseWebsiteRoutingRuleXML(rawRule)
			if err != nil {
				return storage.WebsiteConfig{}, err
			}
			rules = append(rules, parsedRule)
		}
		cfg.RoutingRules = rules
	}

	if err := storage.ValidateWebsiteConfig(cfg); err != nil {
		return storage.WebsiteConfig{}, err
	}
	return cfg, nil
}

func parseWebsiteRoutingRuleXML(raw websiteRoutingRuleDecodeXML) (storage.WebsiteRoutingRule, error) {
	if len(raw.Extra) > 0 || strings.TrimSpace(raw.CharData) != "" {
		return storage.WebsiteRoutingRule{}, malformedXMLError("RoutingRule contains unsupported XML content.")
	}
	if len(raw.Condition) > 1 || len(raw.Redirect) != 1 {
		return storage.WebsiteRoutingRule{}, malformedXMLError("RoutingRule must contain exactly one Redirect element and at most one Condition element.")
	}

	var rule storage.WebsiteRoutingRule
	if len(raw.Condition) == 1 {
		c := raw.Condition[0]
		if len(c.Extra) > 0 || strings.TrimSpace(c.CharData) != "" || len(c.KeyPrefixEquals) > 1 || len(c.HttpErrorCodeReturnedEquals) > 1 {
			return storage.WebsiteRoutingRule{}, malformedXMLError("Condition contains invalid or duplicate elements.")
		}
		cond := &storage.WebsiteRoutingRuleCondition{}
		if len(c.KeyPrefixEquals) == 1 {
			cond.KeyPrefixEquals = c.KeyPrefixEquals[0]
		}
		if len(c.HttpErrorCodeReturnedEquals) == 1 {
			cond.HttpErrorCodeReturnedEquals = c.HttpErrorCodeReturnedEquals[0]
		}
		rule.Condition = cond
	}

	red := raw.Redirect[0]
	if len(red.Extra) > 0 || strings.TrimSpace(red.CharData) != "" ||
		len(red.Protocol) > 1 || len(red.HostName) > 1 ||
		len(red.ReplaceKeyPrefixWith) > 1 || len(red.ReplaceKeyWith) > 1 ||
		len(red.HttpRedirectCode) > 1 {
		return storage.WebsiteRoutingRule{}, malformedXMLError("Redirect contains invalid or duplicate elements.")
	}
	if len(red.Protocol) == 1 {
		rule.Redirect.Protocol = red.Protocol[0]
	}
	if len(red.HostName) == 1 {
		rule.Redirect.HostName = red.HostName[0]
	}
	if len(red.ReplaceKeyPrefixWith) == 1 {
		v := red.ReplaceKeyPrefixWith[0]
		rule.Redirect.ReplaceKeyPrefixWith = &v
	}
	if len(red.ReplaceKeyWith) == 1 {
		v := red.ReplaceKeyWith[0]
		rule.Redirect.ReplaceKeyWith = &v
	}
	if len(red.HttpRedirectCode) == 1 {
		rule.Redirect.HttpRedirectCode = red.HttpRedirectCode[0]
	}
	return rule, nil
}

// MarshalWebsiteConfigurationXML marshals cfg into canonical S3 GetBucketWebsite XML
// prefixed with xml.Header and carrying S3XMLNamespace.
func MarshalWebsiteConfigurationXML(cfg storage.WebsiteConfig) ([]byte, error) {
	doc := WebsiteConfigurationXML{
		XMLNS: S3XMLNamespace,
	}
	if cfg.IndexDocument != nil {
		doc.IndexDocument = &WebsiteIndexDocumentXML{Suffix: cfg.IndexDocument.Suffix}
	}
	if cfg.ErrorDocument != nil {
		doc.ErrorDocument = &WebsiteErrorDocumentXML{Key: cfg.ErrorDocument.Key}
	}
	if cfg.RedirectAllRequestsTo != nil {
		doc.RedirectAllRequestsTo = &WebsiteRedirectAllXML{
			HostName: cfg.RedirectAllRequestsTo.HostName,
			Protocol: cfg.RedirectAllRequestsTo.Protocol,
		}
	}
	if len(cfg.RoutingRules) > 0 {
		rules := make([]WebsiteRoutingRuleXML, 0, len(cfg.RoutingRules))
		for _, r := range cfg.RoutingRules {
			item := WebsiteRoutingRuleXML{
				Redirect: WebsiteRoutingRuleRedirectXML{
					Protocol:         r.Redirect.Protocol,
					HostName:         r.Redirect.HostName,
					HttpRedirectCode: r.Redirect.HttpRedirectCode,
				},
			}
			if r.Condition != nil {
				item.Condition = &WebsiteRoutingRuleConditionXML{
					KeyPrefixEquals:             r.Condition.KeyPrefixEquals,
					HttpErrorCodeReturnedEquals: r.Condition.HttpErrorCodeReturnedEquals,
				}
			}
			if r.Redirect.ReplaceKeyPrefixWith != nil {
				v := *r.Redirect.ReplaceKeyPrefixWith
				item.Redirect.ReplaceKeyPrefixWith = &v
			}
			if r.Redirect.ReplaceKeyWith != nil {
				v := *r.Redirect.ReplaceKeyWith
				item.Redirect.ReplaceKeyWith = &v
			}
			rules = append(rules, item)
		}
		doc.RoutingRules = &WebsiteRoutingRulesXML{Rules: rules}
	}
	return MarshalXML(doc)
}
