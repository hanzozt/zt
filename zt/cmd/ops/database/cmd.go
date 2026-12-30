/*
	Copyright NetFoundry Inc.

	Licensed under the Apache License, Version 2.0 (the "License");
	you may not use this file except in compliance with the License.
	You may obtain a copy of the License at

	https://www.apache.org/licenses/LICENSE-2.0

	Unless required by applicable law or agreed to in writing, software
	distributed under the License is distributed on an "AS IS" BASIS,
	WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
	See the License for the specific language governing permissions and
	limitations under the License.
*/

package database

import (
	"fmt"
	"io"

	"github.com/hanzozt/storage"
	"github.com/hanzozt/zt/v2/zt/util"
	"github.com/spf13/cobra"
	"lux.network/zapdb/bucket"
)

func NewCmdDb(out io.Writer, errOut io.Writer) *cobra.Command {
	cmd := util.NewEmptyParentCmd("db", "Interact with Hanzo ZT ZapDB database stores")

	exploreCmd := &cobra.Command{
		Use:   "explore <ctrl.db>",
		Short: "Dump keys and buckets of a Hanzo ZT ZapDB store",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			db, err := bucket.Open(args[0], &bucket.Options{ReadOnly: true})
			if err != nil {
				return err
			}
			defer func() { _ = db.Close() }()
			return db.View(func(tx storage.Tx) error {
				storage.Traverse(tx, "", dumpVisitor{w: out})
				return nil
			})
		},
	}

	cmd.AddCommand(exploreCmd)
	cmd.AddCommand(NewCompactAction())
	cmd.AddCommand(NewDiskUsageAction())
	cmd.AddCommand(NewAddDebugAdminAction())
	cmd.AddCommand(NewAnonymizeAction())
	cmd.AddCommand(NewDeleteSessionsFromDbCmd())
	cmd.AddCommand(NewGetDbVersionAction())
	cmd.AddCommand(NewSetDbVersionAction())

	return cmd
}

type dumpVisitor struct {
	w io.Writer
}

func (v dumpVisitor) VisitBucket(path string, key []byte, _ storage.Bucket) bool {
	_, _ = fmt.Fprintf(v.w, "[B] %s/%s\n", path, string(key))
	return true
}

func (v dumpVisitor) VisitKeyValue(path string, key, value []byte) bool {
	_, _ = fmt.Fprintf(v.w, "    %s/%s = (%d bytes)\n", path, string(key), len(value))
	return true
}
