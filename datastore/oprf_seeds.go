package datastore

import (
	"fmt"
	"time"

	"github.com/rs/zerolog/log"
	"gorm.io/gorm"
)

// OPRFSeed stores seed data for the Oblivious Pseudorandom Function
type OPRFSeed struct {
	// ID uniquely identifies the OPRF seed
	ID int
	// Seed contains the raw bytes of the OPRF seed value
	Seed []byte
	// CreatedAt records when the seed was created (read-only)
	CreatedAt time.Time `gorm:"<-:false"`
}

// targetOPRFSeedID is the seed ID that must exist; it is created if missing.
const targetOPRFSeedID = 2

func (d *Datastore) GetOrCreateOPRFSeeds(seedGenerator func() []byte) (map[int][]byte, error) {
	var seeds []OPRFSeed

	err := d.DB.Transaction(func(tx *gorm.DB) error {
		// Acquire table lock at start of transaction
		// so we don't create more than one seed if multiple
		// replicas are operating.
		if err := tx.Exec("LOCK TABLE oprf_seeds IN ACCESS EXCLUSIVE MODE").Error; err != nil {
			return fmt.Errorf("error acquiring table lock: %w", err)
		}

		// Try to get all existing seeds
		if err := tx.Find(&seeds).Error; err != nil {
			return fmt.Errorf("error fetching OPRF seeds: %w", err)
		}

		for _, seed := range seeds {
			if seed.ID == targetOPRFSeedID {
				return nil
			}
		}

		newSeed := OPRFSeed{
			ID:   targetOPRFSeedID,
			Seed: seedGenerator(),
		}

		if err := tx.Create(&newSeed).Error; err != nil {
			return fmt.Errorf("error creating OPRF seed: %w", err)
		}

		seeds = append(seeds, newSeed)
		log.Info().Int("seed_id", newSeed.ID).Msg("created target OPRF seed")

		return nil
	})

	seedMap := make(map[int][]byte)
	for _, seed := range seeds {
		seedMap[seed.ID] = seed.Seed
	}

	if err != nil {
		return nil, err
	}

	return seedMap, nil
}
