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
		Short: "Manage S3 Object Lock retention and legal hold",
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
		Short: "Show Object Lock retention and legal hold status",
		Long:  "Display the Object Lock retention mode, retain-until timestamp, and legal hold status for an object.",
		Example: "  snowy s3 lock get s3://backups/snap.tar\n" +
			"  snowy s3 lock get s3://backups/snap.tar --version-id <id> -o json",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: rt.completeS3Only(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runS3LockGet(cmd, rt, args[0], strings.TrimSpace(versionID))
		},
	}

	cmd.Flags().StringVar(&versionID, "version-id", "", "Inspect lock status for a specific object version ID")
	_ = cmd.RegisterFlagCompletionFunc("version-id", rt.completeS3VersionIDs)
	return cmd
}

func runS3LockGet(cmd *cobra.Command, rt *s3Runtime, rawURI, vid string) error {
	format, err := resolveS3OutputFormat(cmd.Flags(), rt.flags, lookupEnv(cmd))
	if err != nil {
		return err
	}
	uri, err := ParseS3ObjectURI(rawURI)
	if err != nil {
		return err
	}
	_, client, cleanup, err := rt.connect(cmd)
	if err != nil {
		return err
	}
	defer cleanup()

	res, err := fetchS3ObjectLock(cmd, client, uri, vid)
	if err != nil {
		return err
	}
	if format != OutputTable {
		return WriteStructured(cmd.OutOrStdout(), format, res)
	}
	if isQuiet(cmd) {
		return writeS3ObjectLockQuiet(cmd, res)
	}
	return writeS3ObjectLockTable(cmd, res)
}

func fetchS3ObjectLock(cmd *cobra.Command, client *s3.Client, uri S3URI, vid string) (s3ObjectLockResult, error) {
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
			return s3ObjectLockResult{}, formatS3ErrorValue(err)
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
			return s3ObjectLockResult{}, formatS3ErrorValue(err)
		}
	} else if lhResp.LegalHold != nil {
		res.LegalHoldStatus = string(lhResp.LegalHold.Status)
	}
	return res, nil
}

func newS3LockSetRetentionCmd(rt *s3Runtime) *cobra.Command {
	var (
		versionID        string
		modeRaw          string
		retainUntilRaw   string
		clearRetention   bool
		bypassGovernance bool
		yes              bool
	)

	cmd := &cobra.Command{
		Use:   "set-retention s3://<bucket>/<key>",
		Short: "Set or clear Object Lock retention on an S3 object",
		Long: "Set GOVERNANCE or COMPLIANCE retention on an S3 object (or clear GOVERNANCE\n" +
			"retention with --clear --bypass-governance). COMPLIANCE retention is irreversible\n" +
			"and requires interactive confirmation or -y/--yes.",
		Example: "  snowy s3 lock set-retention s3://backups/snap.tar --mode GOVERNANCE --retain-until 2027-01-01T00:00:00Z\n" +
			"  snowy s3 lock set-retention s3://backups/snap.tar --mode COMPLIANCE --retain-until 2027-01-01T00:00:00Z -y\n" +
			"  snowy s3 lock set-retention s3://backups/snap.tar --clear --bypass-governance",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: rt.completeS3Only(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runS3LockSetRetention(cmd, rt, args[0], s3LockSetRetentionOpts{
				versionID:        strings.TrimSpace(versionID),
				modeRaw:          modeRaw,
				hasMode:          cmd.Flags().Changed("mode"),
				retainUntilRaw:   retainUntilRaw,
				hasRetainUntil:   cmd.Flags().Changed("retain-until"),
				clearRetention:   clearRetention,
				bypassGovernance: bypassGovernance,
				yes:              yes,
			})
		},
	}

	cmd.Flags().StringVar(&versionID, "version-id", "", "Target a specific object version ID")
	cmd.Flags().StringVar(&modeRaw, "mode", "", "Retention mode: GOVERNANCE or COMPLIANCE")
	cmd.Flags().StringVar(&retainUntilRaw, "retain-until", "", "Retention expiration timestamp in RFC3339 format (UTC)")
	cmd.Flags().BoolVar(&clearRetention, "clear", false, "Clear active GOVERNANCE retention (requires --bypass-governance)")
	cmd.Flags().BoolVar(&bypassGovernance, "bypass-governance", false, "Bypass GOVERNANCE retention restrictions (admin/owner only)")
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "Confirm irreversible COMPLIANCE retention without interactive prompt")
	_ = cmd.RegisterFlagCompletionFunc("mode", completeObjectLockModes)
	_ = cmd.RegisterFlagCompletionFunc("version-id", rt.completeS3VersionIDs)
	registerNoFileFlagCompletions(cmd, "retain-until")
	return cmd
}

type s3LockSetRetentionOpts struct {
	versionID        string
	modeRaw          string
	hasMode          bool
	retainUntilRaw   string
	hasRetainUntil   bool
	clearRetention   bool
	bypassGovernance bool
	yes              bool
}

func runS3LockSetRetention(cmd *cobra.Command, rt *s3Runtime, rawURI string, opts s3LockSetRetentionOpts) error {
	format, err := resolveS3OutputFormat(cmd.Flags(), rt.flags, lookupEnv(cmd))
	if err != nil {
		return err
	}
	uri, err := ParseS3ObjectURI(rawURI)
	if err != nil {
		return err
	}

	retention, err := buildPutObjectRetention(
		opts.clearRetention,
		opts.bypassGovernance,
		opts.hasMode,
		opts.modeRaw,
		opts.hasRetainUntil,
		opts.retainUntilRaw,
	)
	if err != nil {
		return err
	}
	if err := confirmComplianceRetention(cmd, uri, opts.versionID, opts.clearRetention, opts.yes, retention); err != nil {
		return err
	}

	_, client, cleanup, err := rt.connect(cmd)
	if err != nil {
		return err
	}
	defer cleanup()

	input := &s3.PutObjectRetentionInput{
		Bucket:            aws.String(uri.Bucket),
		Key:               aws.String(uri.Key),
		Retention:         retention,
		ChecksumAlgorithm: types.ChecksumAlgorithmCrc32,
	}
	if opts.versionID != "" {
		input.VersionId = aws.String(opts.versionID)
	}
	if opts.bypassGovernance {
		input.BypassGovernanceRetention = aws.Bool(true)
	}

	if _, err := client.PutObjectRetention(cmd.Context(), input); err != nil {
		return formatS3ErrorValue(err)
	}

	if opts.clearRetention {
		return renderClearedRetention(cmd, format, uri, opts.versionID)
	}
	return renderSetRetentionResult(cmd, format, s3ObjectLockResult{
		Bucket:          uri.Bucket,
		Key:             uri.Key,
		VersionID:       opts.versionID,
		Mode:            string(retention.Mode),
		RetainUntilDate: retention.RetainUntilDate.UTC().Format(time.RFC3339),
	})
}

func confirmComplianceRetention(cmd *cobra.Command, uri S3URI, vid string, clearRetention, yes bool, retention *types.ObjectLockRetention) error {
	if clearRetention || retention.Mode != types.ObjectLockRetentionModeCompliance {
		return nil
	}
	prompt := fmt.Sprintf("Set irreversible COMPLIANCE retention on %s until %s?", uri.String(), retention.RetainUntilDate.UTC().Format(time.RFC3339))
	if vid != "" {
		prompt = fmt.Sprintf("Set irreversible COMPLIANCE retention on %s (version %s) until %s?", uri.String(), vid, retention.RetainUntilDate.UTC().Format(time.RFC3339))
	}
	return ConfirmDestructive(cmd, yes, prompt)
}

func renderSetRetentionResult(cmd *cobra.Command, format OutputFormat, res s3ObjectLockResult) error {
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
}

func newS3LockSetLegalHoldCmd(rt *s3Runtime) *cobra.Command {
	var (
		versionID string
		statusRaw string
	)

	cmd := &cobra.Command{
		Use:   "set-legal-hold s3://<bucket>/<key>",
		Short: "Set Object Lock legal hold status on an S3 object",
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
	_ = cmd.RegisterFlagCompletionFunc("version-id", rt.completeS3VersionIDs)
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
		_, err := fmt.Fprintf(cmd.OutOrStdout(), "Cleared retention on %s (version %s).\n", sanitizeDisplayText(uri.String()), sanitizeDisplayText(vid))
		return err
	}
	_, err := fmt.Fprintf(cmd.OutOrStdout(), "Cleared retention on %s.\n", sanitizeDisplayText(uri.String()))
	return err
}

func writeS3ObjectLockQuiet(cmd *cobra.Command, res s3ObjectLockResult) error {
	switch {
	case res.Mode != "" && res.LegalHoldStatus != "":
		_, err := fmt.Fprintf(cmd.OutOrStdout(), "%s\t%s\n", sanitizeDisplayText(res.Mode), sanitizeDisplayText(res.LegalHoldStatus))
		return err
	case res.Mode != "":
		_, err := fmt.Fprintln(cmd.OutOrStdout(), sanitizeDisplayText(res.Mode))
		return err
	case res.LegalHoldStatus != "":
		_, err := fmt.Fprintln(cmd.OutOrStdout(), sanitizeDisplayText(res.LegalHoldStatus))
		return err
	default:
		_, err := fmt.Fprintln(cmd.OutOrStdout(), "-")
		return err
	}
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
