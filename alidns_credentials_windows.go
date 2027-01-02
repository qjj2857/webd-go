//go:build windows

package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

type aliCredentials struct {
	ID     string `json:"id"`
	Secret string `json:"secret"`
}

func aliCredentialsPath(configPath string) string { return configPath + ".alidns" }
func saveAliCredentials(configPath, id, secret string) error {
	if configPath == "" || id == "" || secret == "" {
		return errors.New("阿里云 AccessKey ID 和 Secret 均不能为空")
	}
	plain, err := json.Marshal(aliCredentials{ID: id, Secret: secret})
	if err != nil {
		return err
	}
	sealed, err := protectState(plain, false)
	if err != nil {
		return err
	}
	path := aliCredentialsPath(configPath)
	if err = os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".alidns-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err = tmp.Chmod(0600); err == nil {
		_, err = tmp.Write(sealed)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if e := tmp.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	return atomicConfigReplaceNoBackup(path, sealed)
}
func loadAliCredentials(configPath string) (string, string, error) {
	data, err := os.ReadFile(aliCredentialsPath(configPath))
	if err != nil {
		return "", "", err
	}
	plain, err := protectState(data, true)
	if err != nil {
		return "", "", err
	}
	var c aliCredentials
	if err = json.Unmarshal(plain, &c); err != nil {
		return "", "", err
	}
	if c.ID == "" || c.Secret == "" {
		return "", "", errors.New("empty AliDNS credentials")
	}
	return c.ID, c.Secret, nil
}
func aliCredentialsConfigured(configPath string) bool {
	id, secret, err := loadAliCredentials(configPath)
	return err == nil && id != "" && secret != ""
}
