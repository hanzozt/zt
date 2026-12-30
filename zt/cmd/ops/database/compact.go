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
	"io"
	"os"

	"github.com/hanzozt/storage"
	"github.com/spf13/cobra"
	"lux.network/zapdb/bucket"
)

type CompactAction struct{}

func NewCompactAction() *cobra.Command {
	action := &CompactAction{}

	return &cobra.Command{
		Use:   "compact <src> <dest>",
		Short: "Compact a ZapDB database store (or import a dump/legacy file) into a fresh store",
		Args:  cobra.ExactArgs(2),
		RunE:  action.Run,
	}
}

// Run streams src into a freshly built ZapDB store at dest.
func (o *CompactAction) Run(cmd *cobra.Command, args []string) error {
	info, err := os.Stat(args[0])
	if err != nil {
		return err
	}
	if !info.IsDir() {
		f, err := os.Open(args[0])
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		return bucket.Restore(args[1], f)
	}

	srcDb, err := bucket.Open(args[0], &bucket.Options{ReadOnly: true})
	if err != nil {
		return err
	}
	defer func() { _ = srcDb.Close() }()

	pr, pw := io.Pipe()
	writeErr := make(chan error, 1)
	go func() {
		err := srcDb.View(func(tx storage.Tx) error {
			_, err := tx.WriteTo(pw)
			return err
		})
		_ = pw.CloseWithError(err)
		writeErr <- err
	}()

	restoreErr := bucket.Restore(args[1], pr)
	_ = pr.Close()
	if err := <-writeErr; err != nil && restoreErr == nil {
		return err
	}
	return restoreErr
}
