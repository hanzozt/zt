package enroll

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"
)

func TestEnrollDoesNotLogTheEnrollmentToken(t *testing.T) {
	const token = "secret-enrollment-token"
	dir := t.TempDir()
	jwtPath := filepath.Join(dir, "id.jwt")
	require.NoError(t, os.WriteFile(jwtPath, []byte(token), 0o600))

	out := &bytes.Buffer{}
	log := logrus.StandardLogger()
	was, level := log.Out, log.Level
	log.SetOutput(out)
	log.SetLevel(logrus.TraceLevel)
	t.Cleanup(func() { log.SetOutput(was); log.SetLevel(level) })

	action := &IdentityEnrollAction{}
	action.JwtPath, action.OutputPath = jwtPath, filepath.Join(dir, "id.json")
	require.Error(t, action.Run())
	require.NotContains(t, out.String(), token)
}
