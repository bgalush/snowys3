package migrations

import "go.laravel.com/db"

var All = []db.Migration{
	{Name: "0001_01_01_000000_create_framework_tables", Run: createFrameworkTables},
	{Name: "0002_01_01_000000_create_storage_tables", Run: createStorageTables},
	{Name: "0003_01_01_000000_create_auth_tables", Run: createAuthTables},
	{Name: "0004_01_01_000000_add_versioning_tagging_lifecycle", Run: addVersioningTaggingLifecycle},
	{Name: "0005_01_01_000000_add_checksums_and_object_parts", Run: addChecksumsAndObjectParts},
	{Name: "0006_01_01_000000_add_object_lock", Run: addObjectLock},
	{Name: "0007_01_01_000000_add_at_rest_encryption", Run: addAtRestEncryption},
	{Name: "0008_01_01_000000_add_public_access_block", Run: addPublicAccessBlock},
	{Name: "0009_01_01_000000_add_static_website_hosting", Run: addStaticWebsiteHosting},
	{Name: "0010_01_01_000000_add_webhook_targets", Run: addWebhookTargets},
	{Name: "0011_01_01_000000_add_bucket_notifications", Run: addBucketNotifications},
}
