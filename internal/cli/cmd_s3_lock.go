package cli

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
	"github.com/spf13/cobra"
)

type s3ObjectLockResult struct {
	Bucket          string `json:"bucket" yaml:"bucket"`
	Key             string `json:"key" yaml:"key"`
	VersionID       string `json:"version_id,omitempty" yaml:"version_id,omitempty"`
	Mode            string `json:"mode,omitempty" yaml:"mode,omitempty"`
	RetainUntilDate string `json:"retain_until_date,omitempty" yaml:"retain_until_date,omitempty"`
	LegalHoldStatus string `json:"legal_hold_status,omitempty" yaml:"legal_hold_status,omitempty"`
}

func newS3LockCmd(rt *s3Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "lock",
		Short: "Inspect or update S3 Object Lock retention and legal hold on an object",
		Long:  "Read or modify per-object Object Lock retention and legal hold status via S3 SigV4.",
		Example: "  snowy s3 lock get s3://backups/snap.tar\n" +
			"  snowy s3 lock set-retention s3://backups/snap.tar --mode GOVERNANCE --retain-until 2027-01-01T00:00:00Z\n" +
			"  snowy s3 lock set-legal-hold s3://backups/snap.tar --status ON",
	}
	cmd.AddCommand(
		newS3LockGetCmd(rt),
		newS3LockSetRetentionCmd(rt),
		newS3LockSetLegalHoldCmd(rt),
	)
	return cmd
}

func newS3LockGetCmd(rt *s3Runtime) *cobra.Command {
	var versionID string

	cmd := &cobra.Command{
		Use:   "get s3://<bucket>/<key>",
		Short: "Show Object Lock retention and legal hold status for an S3 object",
		Long:  "Display the Object Lock retention mode, retain-until timestamp, and legal hold status for an object.",
		Example: "  snowy s3 lock get s3://backups/snap.tar\n" +
			"  snowy s3 lock get s3://backups/snap.tar --version-id <id> -o json",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: rt.completeS3Only(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			format, err := resolveS3OutputFormat(cmd.Flags(), rt.flags, lookupEnv(cmd))
			if err != nil {
				return err
			}
			uri, err := ParseS3ObjectURI(args[0])
			if err != nil {
				return err
			}
			_, client, cleanup, err := rt.connect(cmd)
			if err != nil {
				return err
			}
			defer cleanup()

			vid := strings.TrimSpace(versionID)
			retInput := &s3.GetObjectRetentionInput{
				Bucket: aws.String(uri.Bucket),
				Key:    aws.String(uri.Key),
			}
			lhInput := &s3.GetObjectLegalHoldInput{
				Bucket: aws.String(uri.Bucket),
				Key:    aws.String(uri.Key),
			}
			if vid != "" {
				retInput.VersionId = aws.String(vid)
				lhInput.VersionId = aws.String(vid)
			}

			res := s3ObjectLockResult{
				Bucket:    uri.Bucket,
				Key:       uri.Key,
				VersionID: vid,
			}

			retResp, err := client.GetObjectRetention(cmd.Context(), retInput)
			if err != nil {
				if !isS3ErrorCode(err, "NoSuchObjectLockConfiguration") {
					return formatS3ErrorValue(err)
				}
			} else if retResp.Retention != nil {
				res.Mode = string(retResp.Retention.Mode)
				if retResp.Retention.RetainUntilDate != nil {
					res.RetainUntilDate = retResp.Retention.RetainUntilDate.UTC().Format(time.RFC3339)
				}
			}

			lhResp, err := client.GetObjectLegalHold(cmd.Context(), lhInput)
			if err != nil {
				if !isS3ErrorCode(err, "NoSuchObjectLockConfiguration") {
					return formatS3ErrorValue(err)
				}
			} else if lhResp.LegalHold != nil {
				res.LegalHoldStatus = string(lhResp.LegalHold.Status)
			}

			if format != OutputTable {
				return WriteStructured(cmd.OutOrStdout(), format, res)
			}
			return writeS3ObjectLockTable(cmd, res)
		},
	}

	cmd.Flags().StringVar(&versionID, "version-id", "", "Inspect lock status for a specific object version ID")
	return cmd
}

func newS3LockSetRetentionCmd(rt *s3Runtime) *cobra.Command {
	var (
		versionID        string
		modeRaw          string
		retainUntilRaw   string
		clearRetention   bool
		bypassGovernance bool
	)

	cmd := &cobra.Command{
		Use:   "set-retention s3://<bucket>/<key>",
		Short: "Set or clear Object Lock retention on an S3 object",
		Long: "Set GOVERNANCE or COMPLIANCE retention on an S3 object (or clear GOVERNANCE\n" +
			"retention with --clear --bypass-governance).",
		Example: "  snowy s3 lock set-retention s3://backups/snap.tar --mode GOVERNANCE --retain-until 2027-01-01T00:00:00Z\n" +
			"  snowy s3 lock set-retention s3://backups/snap.tar --clear --bypass-governance",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: rt.completeS3Only(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			format, err := resolveS3OutputFormat(cmd.Flags(), rt.flags, lookupEnv(cmd))
			if err != nil {
				return err
			}
			uri, err := ParseS3ObjectURI(args[0])
			if err != nil {
				return err
			}

			retention, err := buildPutObjectRetention(
				clearRetention,
				bypassGovernance,
				cmd.Flags().Changed("mode"),
				modeRaw,
				cmd.Flags().Changed("retain-until"),
				retainUntilRaw,
			)
			if err != nil {
				return err
			}

			_, client, cleanup, err := rt.connect(cmd)
			if err != nil {
				return err
			}
			defer cleanup()

			vid := strings.TrimSpace(versionID)
			input := &s3.PutObjectRetentionInput{
				Bucket:            aws.String(uri.Bucket),
				Key:               aws.String(uri.Key),
				Retention:         retention,
				ChecksumAlgorithm: types.ChecksumAlgorithmCrc32,
			}
			if vid != "" {
				input.VersionId = aws.String(vid)
			}
			if bypassGovernance {
				input.BypassGovernanceRetention = aws.Bool(true)
			}

			if _, err := client.PutObjectRetention(cmd.Context(), input); err != nil {
				return formatS3ErrorValue(err)
			}

			if clearRetention {
				return renderClearedRetention(cmd, format, uri, vid)
			}
			res := s3ObjectLockResult{
				Bucket:          uri.Bucket,
				Key:             uri.Key,
				VersionID:       vid,
				Mode:            string(retention.Mode),
				RetainUntilDate: retention.RetainUntilDate.UTC().Format(time.RFC3339),
			}
			if format != OutputTable {
				return WriteStructured(cmd.OutOrStdout(), format, res)
			}
			if isQuiet(cmd) {
				return nil
			}
			pairs := [][2]string{
				{"BUCKET", sanitizeDisplayText(res.Bucket)},
				{"KEY", sanitizeDisplayText(res.Key)},
			}
			if res.VersionID != "" {
				pairs = append(pairs, [2]string{"VERSION_ID", sanitizeDisplayText(res.VersionID)})
			}
			pairs = append(pairs,
				[2]string{"RETENTION_MODE", sanitizeDisplayText(res.Mode)},
				[2]string{"RETAIN_UNTIL", sanitizeDisplayText(res.RetainUntilDate)},
			)
			return WriteKeyValueTable(cmd.OutOrStdout(), lookupEnv(cmd), pairs)
		},
	}

	cmd.Flags().StringVar(&versionID, "version-id", "", "Target a specific object version ID")
	cmd.Flags().StringVar(&modeRaw, "mode", "", "Retention mode: GOVERNANCE or COMPLIANCE")
	cmd.Flags().StringVar(&retainUntilRaw, "retain-until", "", "Retention expiration timestamp in RFC3339 format (UTC)")
	cmd.Flags().BoolVar(&clearRetention, "clear", false, "Clear active GOVERNANCE retention (requires --bypass-governance)")
	cmd.Flags().BoolVar(&bypassGovernance, "bypass-governance", false, "Bypass GOVERNANCE retention restrictions (admin/owner only)")
	_ = cmd.RegisterFlagCompletionFunc("mode", completeObjectLockModes)
	return cmd
}

func newS3LockSetLegalHoldCmd(rt *s3Runtime) *cobra.Command {
	var (
		versionID string
		statusRaw string
	)

	cmd := &cobra.Command{
		Use:   "set-legal-hold s3://<bucket>/<key>",
		Short: "Set Object Lock legal hold status (ON or OFF) on an S3 object",
		Long:  "Enable (ON) or disable (OFF) an Object Lock legal hold on an S3 object or version.",
		Example: "  snowy s3 lock set-legal-hold s3://backups/snap.tar --status ON\n" +
			"  snowy s3 lock set-legal-hold s3://backups/snap.tar --status OFF --version-id <id>",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: rt.completeS3Only(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			format, err := resolveS3OutputFormat(cmd.Flags(), rt.flags, lookupEnv(cmd))
			if err != nil {
				return err
			}
			uri, err := ParseS3ObjectURI(args[0])
			if err != nil {
				return err
			}
			status, err := parseObjectLockLegalHoldStatus("--status", statusRaw)
			if err != nil {
				return err
			}

			_, client, cleanup, err := rt.connect(cmd)
			if err != nil {
				return err
			}
			defer cleanup()

			vid := strings.TrimSpace(versionID)
			input := &s3.PutObjectLegalHoldInput{
				Bucket:            aws.String(uri.Bucket),
				Key:               aws.String(uri.Key),
				LegalHold:         &types.ObjectLockLegalHold{Status: status},
				ChecksumAlgorithm: types.ChecksumAlgorithmCrc32,
			}
			if vid != "" {
				input.VersionId = aws.String(vid)
			}

			if _, err := client.PutObjectLegalHold(cmd.Context(), input); err != nil {
				return formatS3ErrorValue(err)
			}

			res := s3ObjectLockResult{
				Bucket:          uri.Bucket,
				Key:             uri.Key,
				VersionID:       vid,
				LegalHoldStatus: string(status),
			}
			if format != OutputTable {
				return WriteStructured(cmd.OutOrStdout(), format, res)
			}
			if isQuiet(cmd) {
				return nil
			}
			pairs := [][2]string{
				{"BUCKET", sanitizeDisplayText(res.Bucket)},
				{"KEY", sanitizeDisplayText(res.Key)},
			}
			if res.VersionID != "" {
				pairs = append(pairs, [2]string{"VERSION_ID", sanitizeDisplayText(res.VersionID)})
			}
			pairs = append(pairs, [2]string{"LEGAL_HOLD", sanitizeDisplayText(res.LegalHoldStatus)})
			return WriteKeyValueTable(cmd.OutOrStdout(), lookupEnv(cmd), pairs)
		},
	}

	cmd.Flags().StringVar(&versionID, "version-id", "", "Target a specific object version ID")
	cmd.Flags().StringVar(&statusRaw, "status", "", "Legal hold status: ON or OFF")
	_ = cmd.RegisterFlagCompletionFunc("status", completeLegalHoldStatuses)
	return cmd
}

func buildPutObjectRetention(
	clearRetention, bypassGovernance bool,
	hasMode bool, modeRaw string,
	hasRetainUntil bool, retainUntilRaw string,
) (*types.ObjectLockRetention, error) {
	if clearRetention {
		if hasMode || hasRetainUntil {
			return nil, usageError("--clear cannot be combined with --mode or --retain-until")
		}
		if !bypassGovernance {
			return nil, usageError("--clear requires --bypass-governance")
		}
		return &types.ObjectLockRetention{}, nil
	}
	if !hasMode && !hasRetainUntil {
		return nil, usageError("specify --mode and --retain-until, or pass --clear --bypass-governance")
	}
	if hasMode != hasRetainUntil {
		return nil, usageError("--mode and --retain-until must be specified together")
	}
	mode, err := parseObjectLockRetentionMode("--mode", modeRaw)
	if err != nil {
		return nil, err
	}
	retainUntil, err := parseObjectLockRetainUntil("--retain-until", retainUntilRaw)
	if err != nil {
		return nil, err
	}
	return &types.ObjectLockRetention{
		Mode:            mode,
		RetainUntilDate: aws.Time(retainUntil),
	}, nil
}

func renderClearedRetention(cmd *cobra.Command, format OutputFormat, uri S3URI, vid string) error {
	if format != OutputTable {
		payload := map[string]any{
			"bucket":  uri.Bucket,
			"key":     uri.Key,
			"cleared": true,
		}
		if vid != "" {
			payload["version_id"] = vid
		}
		return WriteStructured(cmd.OutOrStdout(), format, payload)
	}
	if isQuiet(cmd) {
		return nil
	}
	if vid != "" {
		_, err := fmt.Fprintf(cmd.OutOrStdout(), "cleared retention on %s (version %s)\n", sanitizeDisplayText(uri.String()), sanitizeDisplayText(vid))
		return err
	}
	_, err := fmt.Fprintf(cmd.OutOrStdout(), "cleared retention on %s\n", sanitizeDisplayText(uri.String()))
	return err
}

func writeS3ObjectLockTable(cmd *cobra.Command, res s3ObjectLockResult) error {
	pairs := [][2]string{
		{"BUCKET", sanitizeDisplayText(res.Bucket)},
		{"KEY", sanitizeDisplayText(res.Key)},
	}
	if res.VersionID != "" {
		pairs = append(pairs, [2]string{"VERSION_ID", sanitizeDisplayText(res.VersionID)})
	}
	mode := res.Mode
	if mode == "" {
		mode = "-"
	}
	retainUntil := res.RetainUntilDate
	if retainUntil == "" {
		retainUntil = "-"
	}
	legalHold := res.LegalHoldStatus
	if legalHold == "" {
		legalHold = "-"
	}
	pairs = append(pairs,
		[2]string{"RETENTION_MODE", sanitizeDisplayText(mode)},
		[2]string{"RETAIN_UNTIL", sanitizeDisplayText(retainUntil)},
		[2]string{"LEGAL_HOLD", sanitizeDisplayText(legalHold)},
	)
	return WriteKeyValueTable(cmd.OutOrStdout(), lookupEnv(cmd), pairs)
}

func isS3ErrorCode(err error, code string) bool {
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		return apiErr.ErrorCode() == code
	}
	var rawErr *s3RawHTTPError
	if errors.As(err, &rawErr) {
		return rawErr.Code == code
	}
	return false
}
