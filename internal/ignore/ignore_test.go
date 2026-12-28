package ignore

import (
	"path/filepath"
	"testing"

	"github.com/Anoop-v-official/cloudcost/internal/models"
)

func TestIgnorePersistsAndFilters(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".cloudcost", "ignore.json")
	store, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	f := models.Finding{ID: "ebs-unattached-vol-1", ResourceID: "vol-1", Region: "ap-south-1", Title: "x"}
	if err := store.Add(f); err != nil {
		t.Fatal(err)
	}
	reloaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	kept, ignored := reloaded.Filter([]models.Finding{f, {ID: "other", ResourceID: "vol-2"}})
	if ignored != 1 || len(kept) != 1 || kept[0].ID != "other" {
		t.Fatalf("kept=%v ignored=%d", kept, ignored)
	}
}
