# SQLite Write-Ahead Logging Concurrency

Enabling WAL mode appends committed pages to a separate write-ahead log instead of overwriting the main database file directly. Multiple readers continue reading consistent snapshots concurrently while a single serialized writer commits new transactions until a checkpoint folds log frames back into the primary database.
