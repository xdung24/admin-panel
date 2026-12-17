package projects

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

var (
	ErrNotFound        = errors.New("project not found")
	ErrConflict        = errors.New("project changed; reload it before saving or deleting")
	ErrUnauthenticated = errors.New("authentication required")
	ErrForbidden       = errors.New("permission denied")
)

//go:embed schema.sql
var schema string

func Initialize(db *sql.DB) error {
	if _, err := db.Exec(schema); err != nil {
		return fmt.Errorf("initialize projects schema: %w", err)
	}
	return nil
}

type Principal struct {
	Username string
	Role     string
	Readonly bool
	Actor    string
	Source   string
}

type Project struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Status      string `json:"status"`
	Owner       string `json:"owner"`
	Version     int64  `json:"version"`
	CreatedAt   int64  `json:"created_at"`
	UpdatedAt   int64  `json:"updated_at"`
}

type Input struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Status      string `json:"status"`
	Version     int64  `json:"version"`
}

func (input *Input) Validate() error {
	input.Name = strings.TrimSpace(input.Name)
	if !utf8.ValidString(input.Name) || len(input.Name) < 1 || len(input.Name) > 120 {
		return errors.New("name must contain 1-120 UTF-8 bytes")
	}
	if strings.IndexFunc(input.Name, unicode.IsControl) >= 0 {
		return errors.New("name must not contain control characters")
	}
	if !utf8.ValidString(input.Description) || len(input.Description) > 4000 {
		return errors.New("description must contain at most 4000 UTF-8 bytes")
	}
	if input.Status != "planned" && input.Status != "active" && input.Status != "completed" {
		return errors.New("status must be planned, active, or completed")
	}
	return nil
}

func ownerFilter(principal Principal) (string, []any) {
	if principal.Role == "admin" {
		return "1 = 1", nil
	}
	return "owner = ?", []any{principal.Username}
}

const columns = "id, name, description, status, owner, version, created_at, updated_at"

func scanProject(row interface{ Scan(...any) error }) (Project, error) {
	var project Project
	err := row.Scan(&project.ID, &project.Name, &project.Description, &project.Status,
		&project.Owner, &project.Version, &project.CreatedAt, &project.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Project{}, ErrNotFound
	}
	return project, err
}

func list(ctx context.Context, db *sql.DB, principal Principal, limit, offset int) ([]Project, error) {
	filter, args := ownerFilter(principal)
	rows, err := db.QueryContext(ctx, "SELECT "+columns+" FROM projects WHERE "+filter+
		" ORDER BY updated_at DESC, id DESC LIMIT ? OFFSET ?", append(args, limit, offset)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]Project, 0)
	for rows.Next() {
		project, err := scanProject(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, project)
	}
	return items, rows.Err()
}

type projectReader interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func get(ctx context.Context, db projectReader, principal Principal, id int64) (Project, error) {
	filter, args := ownerFilter(principal)
	return scanProject(db.QueryRowContext(ctx,
		"SELECT "+columns+" FROM projects WHERE "+filter+" AND id = ?", append(args, id)...))
}

func create(ctx context.Context, db *sql.DB, principal Principal, input Input) (Project, error) {
	now := time.Now().UTC().Unix()
	result, err := db.ExecContext(ctx,
		"INSERT INTO projects(name, description, status, owner, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
		input.Name, input.Description, input.Status, principal.Username, now, now)
	if err != nil {
		return Project{}, err
	}
	id, err := result.LastInsertId()
	if err != nil {
		return Project{}, err
	}
	return Project{id, input.Name, input.Description, input.Status, principal.Username, 1, now, now}, nil
}

func update(ctx context.Context, db *sql.DB, principal Principal, id int64, input Input) (Project, error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return Project{}, err
	}
	defer tx.Rollback()
	filter, args := ownerFilter(principal)
	now := time.Now().UTC().Unix()
	values := []any{input.Name, input.Description, input.Status, now}
	values = append(values, args...)
	values = append(values, id, input.Version)
	result, err := tx.ExecContext(ctx, `
		UPDATE projects SET name = ?, description = ?, status = ?, updated_at = ?, version = version + 1
		WHERE `+filter+" AND id = ? AND version = ?", values...)
	if err != nil {
		return Project{}, err
	}
	if err := checkMutation(ctx, tx, principal, id, result); err != nil {
		return Project{}, err
	}
	project, err := get(ctx, tx, principal, id)
	if err != nil {
		return Project{}, err
	}
	if err := tx.Commit(); err != nil {
		return Project{}, err
	}
	return project, nil
}

func remove(ctx context.Context, db *sql.DB, principal Principal, id, version int64) error {
	filter, args := ownerFilter(principal)
	args = append(args, id, version)
	result, err := db.ExecContext(ctx, "DELETE FROM projects WHERE "+filter+" AND id = ? AND version = ?", args...)
	if err != nil {
		return err
	}
	return checkMutation(ctx, db, principal, id, result)
}

func checkMutation(ctx context.Context, db projectReader, principal Principal, id int64, result sql.Result) error {
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count == 1 {
		return nil
	}
	if _, err := get(ctx, db, principal, id); err != nil {
		return err
	}
	return ErrConflict
}
