package sdkmatrix

import (
	"crypto/rand"

	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azsecrets"
)

func (s suite) secretLifecycle() {
	name, other := s.prefix+"-secret", s.prefix+"-page"
	versions := map[string]string{}
	var latest string
	for range 2 {
		value := rand.Text()
		r, err := s.secrets.SetSecret(s.ctx, name, azsecrets.SetSecretParameters{Value: &value}, nil)
		s.ok(err)
		s.require(r.ID != nil && r.ID.Name() == name && r.ID.Version() != "", "missing versioned secret ID")
		latest = r.ID.Version()
		versions[latest] = value
	}
	s.require(len(versions) == 2, "set did not create distinct versions")
	readVersions := func() {
		for v, value := range versions {
			r, err := s.secrets.GetSecret(s.ctx, name, v, nil)
			s.ok(err)
			s.require(r.ID != nil && r.ID.Version() == v && r.Value != nil && *r.Value == value, "secret version or value changed")
		}
		r, err := s.secrets.GetSecret(s.ctx, name, "", nil)
		s.ok(err)
		s.require(r.ID != nil && r.ID.Version() == latest, "unexpected latest version")
	}
	readVersions()
	pageValue := rand.Text()
	_, err := s.secrets.SetSecret(s.ctx, other, azsecrets.SetSecretParameters{Value: &pageValue}, nil)
	s.ok(err)
	names := map[string]bool{}
	namesPager := s.secrets.NewListSecretPropertiesPager(nil)
	namePages := 0
	for namesPager.More() {
		page, err := namesPager.NextPage(s.ctx)
		s.ok(err)
		namePages++
		for _, item := range page.Value {
			s.require(item != nil && item.ID != nil, "missing listed secret ID")
			names[item.ID.Name()] = true
		}
	}
	s.require(namePages >= 2 && names[name] && names[other], "name pager did not traverse both fixtures")
	seen := map[string]bool{}
	pager := s.secrets.NewListSecretPropertiesVersionsPager(name, nil)
	pages := 0
	for pager.More() {
		page, err := pager.NextPage(s.ctx)
		s.ok(err)
		pages++
		for _, item := range page.Value {
			s.require(item != nil && item.ID != nil, "missing listed version")
			seen[item.ID.Version()] = true
		}
	}
	s.require(pages == 2 && len(seen) == 2, "version pager did not traverse both pages")
	for v := range versions {
		s.require(seen[v], "version missing from list")
	}
	remove := func() {
		_, err := s.secrets.DeleteSecret(s.ctx, name, nil)
		s.ok(err)
		_, err = s.secrets.GetSecret(s.ctx, name, "", nil)
		s.rejected(err, 404, "SecretNotFound")
		deleted, err := s.secrets.GetDeletedSecret(s.ctx, name, nil)
		s.ok(err)
		s.require(deleted.RecoveryID != nil, "missing deleted secret recovery ID")
	}
	remove()
	_, err = s.secrets.RecoverDeletedSecret(s.ctx, name, nil)
	s.ok(err)
	readVersions()
	backup, err := s.secrets.BackupSecret(s.ctx, name, nil)
	s.ok(err)
	s.require(len(backup.Value) > 0, "missing backup")
	remove()
	_, err = s.secrets.PurgeDeletedSecret(s.ctx, name, nil)
	s.ok(err)
	_, err = s.secrets.GetDeletedSecret(s.ctx, name, nil)
	s.rejected(err, 404, "SecretNotFound")
	_, err = s.secrets.RestoreSecret(s.ctx, azsecrets.RestoreSecretParameters{SecretBackup: backup.Value}, nil)
	s.ok(err)
	readVersions()
}
