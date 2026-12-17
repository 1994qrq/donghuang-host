package vuln

// The pool exists only while Load owns its freshly decoded snapshot. It must
// never be applied to a Scan result or a snapshot already visible to readers:
// those values may share slices with previous snapshots.
//
// These bounds affect memory savings only. After a bound is reached, existing
// entries can still be reused and every other string keeps its original value.
const (
	loadedStringEntryLimit = 16 * 1024
	loadedStringByteLimit  = 2 << 20
)

type loadedStringPool struct {
	values                map[string]string
	bytes                 int
	entryLimit, byteLimit int
}

func (p *loadedStringPool) text(value string) string {
	if value == "" {
		return value
	}
	if shared, ok := p.values[value]; ok {
		return shared
	}
	if len(p.values) >= p.entryLimit || len(value) > p.byteLimit-p.bytes {
		return value
	}
	if p.values == nil {
		p.values = make(map[string]string)
	}
	p.values[value] = value
	p.bytes += len(value)
	return value
}

func (p *loadedStringPool) fields(values ...*string) {
	for _, value := range values {
		*value = p.text(*value)
	}
}

func (p *loadedStringPool) strings(values []string) {
	for i := range values {
		values[i] = p.text(values[i])
	}
}

func (p *loadedStringPool) references(values []Reference) {
	for i := range values {
		r := &values[i]
		p.fields(&r.URL, &r.Title, &r.SHA256, &r.RecordKey, &r.Excerpt)
	}
}

func (p *loadedStringPool) snapshot(s *Snapshot) {
	// Advisory prose, source metadata, status labels and evidence identities are
	// shared across many binary packages. Keep the field list explicit; in
	// particular do not traverse runtime inventory objects or time internals.
	for i := range s.Findings {
		f := &s.Findings[i]
		p.fields(&f.Reason, &f.Remediation, &f.Command, &f.Summary,
			&f.Vulnerability, &f.Component, &f.Architecture, &f.SourcePackage,
			&f.SourceVersion, &f.Ecosystem, &f.Installed, &f.Fixed,
			&f.Status, &f.Severity, &f.ReasonCode, &f.SourceVerification,
			&f.SourceConflictKind, &f.Path, &f.NextAction, &f.Mitigation,
			&f.DetectionCandidate, &f.PreviousStatus, &f.Model,
			&f.RecordKind, &f.SubjectKind, &f.RuntimeDisposition,
			&f.LastConfirmedStatus, &f.HostSubjectKey, &f.RuntimeHostKey,
			&f.RuntimeSubjectKey, &f.DiskAssessment, &f.RuntimeAssessment)
		p.strings(f.Aliases)
		p.strings(f.OriginHashes)
		p.strings(f.EvidenceIDs)
		p.strings(f.CoverageIDs)
		p.strings(f.AssetIDs)
		p.strings(f.DirectAssetIDs)
		p.strings(f.IndirectAssetIDs)
		p.strings(f.RuntimeComponentIDs)
		p.strings(f.RuntimeTargetKeys)
		p.strings(f.RuntimeProcesses)
		for _, observations := range [][]RuntimeObservation{f.RuntimeObservations, f.PendingRuntimeProcesses} {
			for j := range observations {
				o := &observations[j]
				p.fields(&o.Process, &o.LivenessKey, &o.Version, &o.TargetKey, &o.BootID, &o.Method, &o.BinarySHA256)
			}
		}
		p.strings(f.ReasonCodes)
		p.references(f.References)
		for j := range f.Conditions {
			condition := &f.Conditions[j]
			p.fields(&condition.Description, &condition.Status)
			p.strings(condition.EvidenceIDs)
		}
		for j := range f.Packages {
			pkg := &f.Packages[j]
			p.fields(&pkg.Name, &pkg.Installed, &pkg.Fixed, &pkg.Status,
				&pkg.Reason, &pkg.RuntimeDisposition)
		}
		for j := range f.RuntimeMembers {
			member := &f.RuntimeMembers[j]
			p.fields(&member.SubjectKey, &member.Version, &member.Status, &member.Reason)
			p.strings(member.ComponentIDs)
		}
		if f.LegacyRuntime != nil {
			p.fields(&f.LegacyRuntime.Status, &f.LegacyRuntime.Reason)
		}
	}
	for i := range s.Sources {
		source := &s.Sources[i]
		p.fields(&source.ID, &source.URL, &source.State, &source.Detail, &source.SHA256)
	}
	for i := range s.Coverage {
		c := &s.Coverage[i]
		p.fields(&c.Kind, &c.ReasonCode, &c.Vulnerability, &c.Conclusion,
			&c.FixedVersion, &c.Path, &c.Ecosystem, &c.Component,
			&c.Architecture, &c.Version, &c.State, &c.Detail)
		p.strings(c.ScopeEvidenceIDs)
		p.strings(c.AdvisoryIDs)
		p.strings(c.EvidenceIDs)
		p.strings(c.SourceHashes)
		p.strings(c.TargetKeys)
		p.strings(c.AssetIDs)
		p.strings(c.RuntimeComponentIDs)
		p.references(c.References)
		for key, value := range c.Facts {
			c.Facts[key] = p.text(value)
		}
	}
	p.strings(s.Warnings)
}

func internLoadedSnapshotStrings(s *Snapshot) {
	pool := loadedStringPool{entryLimit: loadedStringEntryLimit, byteLimit: loadedStringByteLimit}
	pool.snapshot(s)
}
