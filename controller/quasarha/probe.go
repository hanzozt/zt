// Copyright 2026 Hanzo AI Inc. All rights reserved.
// Licensed under the Apache License, Version 2.0.

package quasarha

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"

	"github.com/hanzozt/zt/v2/common/pqtls"
	"gopkg.in/yaml.v3"
)

// probePath is an open read of the client API that goes to the database.
const probePath = "/edge/client/v1/external-jwt-signers?limit=1"

// ProbeFromConfig returns a Config.Probe that asks the first web listener of the
// controller config at cfgPath for a read.
func ProbeFromConfig(cfgPath string) (func(context.Context) error, error) {
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		return nil, fmt.Errorf("quasarha: read controller config %s: %w", cfgPath, err)
	}
	var parsed struct {
		Web []struct {
			BindPoints []struct {
				Interface string `yaml:"interface"`
			} `yaml:"bindPoints"`
		} `yaml:"web"`
	}
	if err := yaml.Unmarshal(raw, &parsed); err != nil {
		return nil, fmt.Errorf("quasarha: parse controller config %s: %w", cfgPath, err)
	}
	if len(parsed.Web) == 0 || len(parsed.Web[0].BindPoints) == 0 {
		return nil, fmt.Errorf("quasarha: controller config %s has no web listener", cfgPath)
	}
	host, port, err := net.SplitHostPort(parsed.Web[0].BindPoints[0].Interface)
	if err != nil {
		return nil, fmt.Errorf("quasarha: controller config %s: %w", cfgPath, err)
	}
	if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
		host = "127.0.0.1"
	}
	return probe("https://" + net.JoinHostPort(host, port) + probePath), nil
}

// probe reads url on a new connection each time, so it also tests the listener.
// It sends nothing secret and asks only whether this process answers, so the
// certificate is not checked.
func probe(url string) func(context.Context) error {
	client := &http.Client{Transport: &http.Transport{
		TLSClientConfig:   pqtls.EnforceStrictPQ(&tls.Config{InsecureSkipVerify: true}),
		DisableKeepAlives: true,
	}}
	return func(ctx context.Context) error {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return err
		}
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		defer func() { _ = resp.Body.Close() }()
		if _, err := io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20)); err != nil {
			return err
		}
		if resp.StatusCode >= http.StatusInternalServerError {
			return fmt.Errorf("controller answered %s", resp.Status)
		}
		return nil
	}
}
