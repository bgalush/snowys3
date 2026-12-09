package notifications

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/bgalush/snowys3/internal/storage"
)

const (
	// S3EventVersion is the AWS S3 Event Notification payload schema version.
	S3EventVersion = "2.1"
	// S3EventSource is the AWS S3 event source identifier.
	S3EventSource = "aws:s3"
	// S3SchemaVersion is the nested s3 entity schema version.
	S3SchemaVersion = "1.0"
	// DefaultAWSRegion is the canonical region reported by SnowyS3.
	DefaultAWSRegion = "us-east-1"
	// DefaultHostID is the x-amz-id-2 value reported in event responseElements.
	DefaultHostID = "snowys3"
)

// Event describes an S3 bucket/object mutation emitted to the notification dispatcher.
type Event struct {
	EventName       string
	EventTime       time.Time
	Bucket          string
	BucketOwnerID   string
	ObjectKey       string
	ObjectSize      *int64
	ObjectETag      string
	ObjectVersionID string
	PrincipalID     string
	SourceIPAddress string
	RequestID       string
}

// Payload is the canonical AWS S3 Event Notification JSON document ({"Records": [...]}).
type Payload struct {
	Records []Record `json:"Records"`
}

// Record represents a single AWS S3 event record inside Payload.
type Record struct {
	EventVersion      string            `json:"eventVersion"`
	EventSource       string            `json:"eventSource"`
	AWSRegion         string            `json:"awsRegion"`
	EventTime         string            `json:"eventTime"`
	EventName         string            `json:"eventName"`
	UserIdentity      UserIdentity      `json:"userIdentity"`
	RequestParameters RequestParameters `json:"requestParameters"`
	ResponseElements  ResponseElements  `json:"responseElements"`
	S3                S3Entity          `json:"s3"`
}

// UserIdentity identifies the principal that triggered the S3 event.
type UserIdentity struct {
	PrincipalID string `json:"principalId"`
}

// RequestParameters carries request metadata such as source IP.
type RequestParameters struct {
	SourceIPAddress string `json:"sourceIPAddress"`
}

// ResponseElements carries S3 response identifiers.
type ResponseElements struct {
	XAmzRequestID string `json:"x-amz-request-id"`
	XAmzID2       string `json:"x-amz-id-2"`
}

// S3Entity carries the S3-specific metadata for the event record.
type S3Entity struct {
	S3SchemaVersion string         `json:"s3SchemaVersion"`
	ConfigurationID string         `json:"configurationId"`
	Bucket          S3BucketEntity `json:"bucket"`
	Object          S3ObjectEntity `json:"object"`
}

// S3BucketEntity identifies the bucket affected by the event.
type S3BucketEntity struct {
	Name          string       `json:"name"`
	OwnerIdentity UserIdentity `json:"ownerIdentity"`
	ARN           string       `json:"arn"`
}

// S3ObjectEntity identifies the object affected by the event.
type S3ObjectEntity struct {
	Key       string `json:"key"`
	Size      *int64 `json:"size,omitempty"`
	ETag      string `json:"eTag,omitempty"`
	VersionID string `json:"versionId,omitempty"`
	Sequencer string `json:"sequencer"`
}

// NormalizeEventName strips an optional leading "s3:" prefix so JSON eventName
// matches canonical AWS S3 Event Notification format (e.g. "ObjectCreated:Put").
func NormalizeEventName(name string) string {
	return strings.TrimPrefix(strings.TrimSpace(name), "s3:")
}

// BucketARN returns the canonical AWS-style S3 ARN for a bucket.
func BucketARN(bucket string) string {
	return "arn:aws:s3:::" + bucket
}

// BuildPayload constructs a canonical AWS S3 Event Notification JSON payload
// for a single matched bucket notification rule.
func BuildPayload(ev Event, configurationID, sequencer string) Payload {
	eventTime := ev.EventTime.UTC()
	if eventTime.IsZero() {
		eventTime = time.Now().UTC()
	}
	eventName := NormalizeEventName(ev.EventName)

	var sizeCopy *int64
	if ev.ObjectSize != nil {
		sz := *ev.ObjectSize
		sizeCopy = &sz
	}

	versionID := ev.ObjectVersionID
	if versionID == storage.NullVersionID {
		versionID = ""
	}

	etag := strings.Trim(strings.TrimSpace(ev.ObjectETag), `"`)

	return Payload{
		Records: []Record{
			{
				EventVersion: S3EventVersion,
				EventSource:  S3EventSource,
				AWSRegion:    DefaultAWSRegion,
				EventTime:    eventTime.Format("2006-01-02T15:04:05.000Z"),
				EventName:    eventName,
				UserIdentity: UserIdentity{
					PrincipalID: ev.PrincipalID,
				},
				RequestParameters: RequestParameters{
					SourceIPAddress: ev.SourceIPAddress,
				},
				ResponseElements: ResponseElements{
					XAmzRequestID: ev.RequestID,
					XAmzID2:       DefaultHostID,
				},
				S3: S3Entity{
					S3SchemaVersion: S3SchemaVersion,
					ConfigurationID: configurationID,
					Bucket: S3BucketEntity{
						Name:          ev.Bucket,
						OwnerIdentity: UserIdentity{PrincipalID: ev.BucketOwnerID},
						ARN:           BucketARN(ev.Bucket),
					},
					Object: S3ObjectEntity{
						Key:       ev.ObjectKey,
						Size:      sizeCopy,
						ETag:      etag,
						VersionID: versionID,
						Sequencer: sequencer,
					},
				},
			},
		},
	}
}

// EncodePayload marshals a canonical AWS S3 Event Notification JSON payload.
func EncodePayload(ev Event, configurationID, sequencer string) ([]byte, error) {
	return json.Marshal(BuildPayload(ev, configurationID, sequencer))
}
