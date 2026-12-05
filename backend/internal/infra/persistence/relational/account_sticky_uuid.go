package relational

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/chenyme/grok2api/backend/internal/domain/account"
	"github.com/chenyme/grok2api/backend/internal/repository"
	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const stickyProxyUUIDBackfillBatchSize = 500

var _ repository.StickyProxyUUIDRepository = (*AccountRepository)(nil)

// EnsureAllStickyProxyUUIDs assigns a unique UUID v4 to every account across
// all provider pools whose sticky_proxy_uuid is currently empty.
func (r *AccountRepository) EnsureAllStickyProxyUUIDs(ctx context.Context) (int64, error) {
	return r.EnsureProvidersStickyProxyUUIDs(ctx, account.Providers()...)
}

// EnsureProvidersStickyProxyUUIDs assigns a unique UUID v4 to every account in
// the supplied provider pools whose sticky_proxy_uuid is currently empty.
// Conditional per-row updates keep concurrent backfills and rotations safe.
func (r *AccountRepository) EnsureProvidersStickyProxyUUIDs(ctx context.Context, providers ...account.Provider) (int64, error) {
	providerNames := uniqueValidProviderNames(providers)
	if len(providerNames) == 0 {
		return 0, nil
	}
	var totalUpdated int64
	affectedProviders := make(map[account.Provider]struct{}, len(providerNames))
	var afterID uint64
	for {
		var rows []struct {
			ID       uint64
			Provider string
		}
		if err := r.db.db.WithContext(ctx).
			Model(&accountModel{}).
			Select("id", "provider").
			Where("id > ? AND provider IN ? AND sticky_proxy_uuid = ''", afterID, providerNames).
			Order("id ASC").
			Limit(stickyProxyUUIDBackfillBatchSize).
			Find(&rows).Error; err != nil {
			return totalUpdated, mapError(err)
		}
		if len(rows) == 0 {
			break
		}
		afterID = rows[len(rows)-1].ID
		now := time.Now().UTC()
		var batchUpdated int64
		batchProviders := make(map[account.Provider]struct{}, len(providerNames))
		if err := r.db.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
			for _, row := range rows {
				result := tx.Model(&accountModel{}).
					Where("id = ? AND sticky_proxy_uuid = ''", row.ID).
					Updates(map[string]any{
						"sticky_proxy_uuid": uuid.NewString(),
						"updated_at":        now,
					})
				if result.Error != nil {
					return result.Error
				}
				if result.RowsAffected > 0 {
					batchUpdated += result.RowsAffected
					batchProviders[account.Provider(row.Provider)] = struct{}{}
				}
			}
			return nil
		}); err != nil {
			return totalUpdated, mapError(err)
		}
		totalUpdated += batchUpdated
		for providerValue := range batchProviders {
			affectedProviders[providerValue] = struct{}{}
		}
		if len(rows) < stickyProxyUUIDBackfillBatchSize {
			break
		}
	}
	for _, providerName := range providerNames {
		providerValue := account.Provider(providerName)
		if _, affected := affectedProviders[providerValue]; !affected {
			continue
		}
		r.notifyInvalidation(ctx, repository.InvalidationEvent{
			Kind:     repository.InvalidationAccountStateChanged,
			Provider: providerValue,
		})
	}
	return totalUpdated, nil
}

// ClearProvidersStickyProxyUUIDs clears sticky_proxy_uuid in bounded batches for
// accounts belonging to the supplied provider pools.
func (r *AccountRepository) ClearProvidersStickyProxyUUIDs(ctx context.Context, providers ...account.Provider) (int64, error) {
	providerNames := uniqueValidProviderNames(providers)
	if len(providerNames) == 0 {
		return 0, nil
	}
	var totalCleared int64
	affectedProviders := make(map[account.Provider]struct{}, len(providerNames))
	var afterID uint64
	for {
		var rows []struct {
			ID       uint64
			Provider string
		}
		if err := r.db.db.WithContext(ctx).
			Model(&accountModel{}).
			Select("id", "provider").
			Where("id > ? AND provider IN ? AND sticky_proxy_uuid <> ''", afterID, providerNames).
			Order("id ASC").
			Limit(stickyProxyUUIDBackfillBatchSize).
			Find(&rows).Error; err != nil {
			return totalCleared, mapError(err)
		}
		if len(rows) == 0 {
			break
		}
		afterID = rows[len(rows)-1].ID
		now := time.Now().UTC()
		idsByProvider := make(map[string][]uint64, len(providerNames))
		for _, row := range rows {
			idsByProvider[row.Provider] = append(idsByProvider[row.Provider], row.ID)
		}
		var batchCleared int64
		batchProviders := make(map[account.Provider]struct{}, len(providerNames))
		if err := r.db.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
			for _, providerName := range providerNames {
				ids := idsByProvider[providerName]
				if len(ids) == 0 {
					continue
				}
				result := tx.Model(&accountModel{}).
					Where("id IN ? AND sticky_proxy_uuid <> ''", ids).
					Updates(map[string]any{
						"sticky_proxy_uuid": "",
						"updated_at":        now,
					})
				if result.Error != nil {
					return result.Error
				}
				if result.RowsAffected > 0 {
					batchCleared += result.RowsAffected
					batchProviders[account.Provider(providerName)] = struct{}{}
				}
			}
			return nil
		}); err != nil {
			return totalCleared, mapError(err)
		}
		totalCleared += batchCleared
		for providerValue := range batchProviders {
			affectedProviders[providerValue] = struct{}{}
		}
		if len(rows) < stickyProxyUUIDBackfillBatchSize {
			break
		}
	}
	for _, providerName := range providerNames {
		providerValue := account.Provider(providerName)
		if _, affected := affectedProviders[providerValue]; !affected {
			continue
		}
		r.notifyInvalidation(ctx, repository.InvalidationEvent{
			Kind:     repository.InvalidationAccountStateChanged,
			Provider: providerValue,
		})
	}
	return totalCleared, nil
}

// EnsureAccountStickyProxyUUID lazily binds a UUID v4 to one account if empty.
// Concurrent callers for the same account converge on the single persisted UUID.
func (r *AccountRepository) EnsureAccountStickyProxyUUID(ctx context.Context, accountID uint64) (string, error) {
	if accountID == 0 {
		return "", repository.ErrNotFound
	}
	var current struct {
		Provider        string
		StickyProxyUUID string
	}
	if err := r.db.db.WithContext(ctx).
		Model(&accountModel{}).
		Select("provider", "sticky_proxy_uuid").
		Where("id = ?", accountID).
		Take(&current).Error; err != nil {
		return "", mapError(err)
	}
	if existing := strings.TrimSpace(current.StickyProxyUUID); existing != "" {
		return existing, nil
	}
	candidate := uuid.NewString()
	result := r.db.db.WithContext(ctx).
		Model(&accountModel{}).
		Where("id = ? AND sticky_proxy_uuid = ''", accountID).
		Updates(map[string]any{
			"sticky_proxy_uuid": candidate,
			"updated_at":        time.Now().UTC(),
		})
	if result.Error != nil {
		return "", mapError(result.Error)
	}
	if result.RowsAffected == 1 {
		r.notifyInvalidation(ctx, repository.InvalidationEvent{
			Kind:      repository.InvalidationAccountStateChanged,
			Provider:  account.Provider(current.Provider),
			AccountID: accountID,
		})
		return candidate, nil
	}
	var reloaded struct {
		StickyProxyUUID string
	}
	if err := r.db.db.WithContext(ctx).
		Model(&accountModel{}).
		Select("sticky_proxy_uuid").
		Where("id = ?", accountID).
		Take(&reloaded).Error; err != nil {
		return "", mapError(err)
	}
	if persisted := strings.TrimSpace(reloaded.StickyProxyUUID); persisted != "" {
		return persisted, nil
	}
	return "", errors.New("账号粘性代理 UUID 写入未生效")
}

// RotateAccountStickyProxyUUID replaces one account's sticky UUID with a fresh
// UUID v4 and returns the previous UUID alongside the reloaded credential.
func (r *AccountRepository) RotateAccountStickyProxyUUID(ctx context.Context, accountID uint64) (string, account.Credential, error) {
	if accountID == 0 {
		return "", account.Credential{}, repository.ErrNotFound
	}
	var previousUUID string
	var storedProvider account.Provider
	err := r.db.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		query := tx.Model(&accountModel{}).Select("id", "provider", "sticky_proxy_uuid").Where("id = ?", accountID)
		if tx.Dialector.Name() == "postgres" {
			query = query.Clauses(clause.Locking{Strength: "UPDATE"})
		}
		var existing struct {
			ID              uint64
			Provider        string
			StickyProxyUUID string
		}
		if err := query.Take(&existing).Error; err != nil {
			return err
		}
		previousUUID = strings.TrimSpace(existing.StickyProxyUUID)
		storedProvider = account.Provider(existing.Provider)
		return tx.Model(&accountModel{}).
			Where("id = ?", accountID).
			Updates(map[string]any{
				"sticky_proxy_uuid": uuid.NewString(),
				"updated_at":        time.Now().UTC(),
			}).Error
	})
	if err != nil {
		return "", account.Credential{}, mapError(err)
	}
	r.notifyInvalidation(ctx, repository.InvalidationEvent{
		Kind:      repository.InvalidationAccountStateChanged,
		Provider:  storedProvider,
		AccountID: accountID,
	})
	stored, err := r.Get(ctx, accountID)
	if err != nil {
		return previousUUID, account.Credential{}, err
	}
	return previousUUID, stored, nil
}

// RotateAccountsStickyProxyUUID atomically rotates sticky UUIDs for a batch of
// accounts belonging to one provider pool.
func (r *AccountRepository) RotateAccountsStickyProxyUUID(ctx context.Context, providerValue account.Provider, ids []uint64) ([]string, int64, error) {
	uniqueIDs := uniqueSortedAccountIDs(ids)
	if len(uniqueIDs) == 0 {
		return nil, 0, nil
	}
	var previousUUIDs []string
	var updated int64
	err := r.db.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		now := time.Now().UTC()
		previousUUIDs = make([]string, 0, len(uniqueIDs))
		for start := 0; start < len(uniqueIDs); start += stickyProxyUUIDBackfillBatchSize {
			end := min(start+stickyProxyUUIDBackfillBatchSize, len(uniqueIDs))
			chunk := uniqueIDs[start:end]
			query := tx.Model(&accountModel{}).
				Select("id", "sticky_proxy_uuid").
				Where("provider = ? AND id IN ?", providerValue, chunk).
				Order("id ASC")
			if tx.Dialector.Name() == "postgres" {
				query = query.Clauses(clause.Locking{Strength: "UPDATE"})
			}
			var rows []struct {
				ID              uint64
				StickyProxyUUID string
			}
			if err := query.Find(&rows).Error; err != nil {
				return err
			}
			if len(rows) != len(chunk) {
				return repository.ErrAccountPoolMismatch
			}
			for _, row := range rows {
				if prev := strings.TrimSpace(row.StickyProxyUUID); prev != "" {
					previousUUIDs = append(previousUUIDs, prev)
				}
				result := tx.Model(&accountModel{}).
					Where("id = ?", row.ID).
					Updates(map[string]any{
						"sticky_proxy_uuid": uuid.NewString(),
						"updated_at":        now,
					})
				if result.Error != nil {
					return result.Error
				}
				updated += result.RowsAffected
			}
		}
		return nil
	})
	if err != nil {
		return nil, 0, mapError(err)
	}
	if updated > 0 {
		r.notifyInvalidation(ctx, repository.InvalidationEvent{
			Kind:     repository.InvalidationAccountStateChanged,
			Provider: providerValue,
		})
	}
	return previousUUIDs, updated, nil
}

func uniqueSortedAccountIDs(values []uint64) []uint64 {
	if len(values) == 0 {
		return nil
	}
	sorted := make([]uint64, 0, len(values))
	for _, id := range values {
		if id != 0 {
			sorted = append(sorted, id)
		}
	}
	slices.Sort(sorted)
	return slices.Compact(sorted)
}

func uniqueValidProviderNames(values []account.Provider) []string {
	if len(values) == 0 {
		return nil
	}
	names := make([]string, 0, len(values))
	for _, value := range values {
		if value.IsValid() {
			names = append(names, string(value))
		}
	}
	slices.Sort(names)
	return slices.Compact(names)
}
