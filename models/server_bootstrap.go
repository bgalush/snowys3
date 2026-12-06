package models

import "time"

type ServerBootstrap struct {
	ID             int64      `json:"id"`
	SetupTokenHash string     `json:"-"`
	ConsumedAt     *time.Time `json:"consumed_at"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

func (ServerBootstrap) TableName() string {
	return "server_bootstrap"
}
