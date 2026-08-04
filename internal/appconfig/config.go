package appconfig

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/systeampl/dnsops/internal/dnsaddr"

	"gopkg.in/yaml.v3"
)

type Config struct {
	Resolver          string              `yaml:"resolver" json:"resolver,omitempty"`
	Output            string              `yaml:"output" json:"output,omitempty"`
	Profiles          map[string][]string `yaml:"profiles" json:"profiles,omitempty"`
	PropagateProfiles []string            `yaml:"propagate_profiles" json:"propagate_profiles,omitempty"`
	CompareProfiles   []string            `yaml:"compare_profiles" json:"compare_profiles,omitempty"`
}

func DefaultPath() (string, error) {
	if v := strings.TrimSpace(os.Getenv("DNSOPS_CONFIG")); v != "" {
		return v, nil
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "dnsops", "config.yaml"), nil
}

func Load(path string) (Config, error) {
	if strings.TrimSpace(path) == "" {
		var err error
		path, err = DefaultPath()
		if err != nil {
			return Config{}, err
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Config{}, nil
		}
		return Config{}, err
	}
	var cfg Config
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(&cfg); err != nil {
		return Config{}, err
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			return Config{}, fmt.Errorf("configuration must contain exactly one YAML document")
		}
		return Config{}, err
	}
	if err := validate(cfg); err != nil {
		return Config{}, fmt.Errorf("%s: %w", path, err)
	}
	return cfg, nil
}

func validate(cfg Config) error {
	switch strings.ToLower(strings.TrimSpace(cfg.Output)) {
	case "", "raw", "json", "yaml":
	default:
		return fmt.Errorf("output must be one of raw, json, yaml")
	}
	if strings.TrimSpace(cfg.Resolver) != "" {
		if _, err := dnsaddr.Normalize(cfg.Resolver); err != nil {
			return fmt.Errorf("resolver: %w", err)
		}
	}
	for name, resolvers := range cfg.Profiles {
		if strings.TrimSpace(name) == "" {
			return fmt.Errorf("profile name must not be empty")
		}
		if len(resolvers) == 0 {
			return fmt.Errorf("profile %q has no resolvers", name)
		}
		for i, resolver := range resolvers {
			if _, err := dnsaddr.Normalize(resolver); err != nil {
				return fmt.Errorf("profile %q resolver[%d]: %w", name, i, err)
			}
		}
	}
	return nil
}
