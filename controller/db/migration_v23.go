package db

import (
	"time"

	"github.com/hanzozt/storage"
)

func (m *Migrations) addProcessMultiPostureCheck(step *storage.MigrationStep) {
	windows := OperatingSystem{
		OsType:     "Windows",
		OsVersions: []string{},
	}

	linux := OperatingSystem{
		OsType:     "Linux",
		OsVersions: []string{},
	}

	macOS := OperatingSystem{
		OsType:     "macOS",
		OsVersions: []string{},
	}

	processCheckType := &PostureCheckType{
		BaseExtEntity: storage.BaseExtEntity{
			Id:        "PROCESS_MULTI",
			CreatedAt: time.Now(),
			UpdatedAt: time.Now(),
			Tags:      map[string]interface{}{},
			Migrate:   false,
		},
		Name: "Process Multi Check",
		OperatingSystems: []OperatingSystem{
			windows,
			macOS,
			linux,
		},
	}

	if err := m.stores.PostureCheckType.Create(step.Ctx, processCheckType); err != nil {
		step.SetError(err)
		return
	}
}
