import { describe, expect, it } from 'vitest';

import { checkInputAgainstScope, extractSecondaryReferences, readTeamReferences } from './check-input-against-scope';

const team = { kind: 'team' as const, apiTokenId: 1, teamId: 7, organisationId: 'org_a' };
const org = { kind: 'organisation' as const, apiTokenId: 1, teamId: null, organisationId: 'org_a' };
const instance = { kind: 'instance' as const, apiTokenId: 1, teamId: null, organisationId: null };

describe('checkInputAgainstScope', () => {
  it('allows anything for instance tokens', () => {
    expect(checkInputAgainstScope(instance, { organisationId: 'org_z', teamId: 99 }, '/organisation/x')).toBeNull();
    expect(checkInputAgainstScope(instance, {}, '/admin/user/1')).toBeNull();
    expect(checkInputAgainstScope(instance, { name: 'New Org' }, '/organisation/create')).toBeNull();
  });

  it('rejects TEAM tokens on organisation and admin paths', () => {
    expect(checkInputAgainstScope(team, {}, '/organisation/org_a')).toEqual({
      status: 403,
      message: 'This endpoint requires an ORGANISATION or INSTANCE-scoped API token',
    });
    expect(checkInputAgainstScope(team, {}, '/admin/user')).toMatchObject({ status: 403 });
  });

  it('rejects TEAM tokens on team management paths', () => {
    expect(checkInputAgainstScope(team, { teamId: 7 }, '/team/7')).toMatchObject({ status: 403 });
  });

  it('TEAM token may only reference its own team on document paths', () => {
    expect(checkInputAgainstScope(team, { teamId: 7 }, '/document')).toBeNull();
    expect(checkInputAgainstScope(team, { teamId: 8 }, '/document')).toMatchObject({ status: 403 });
    expect(checkInputAgainstScope(team, { transferTeamId: 8 }, '/document')).toMatchObject({ status: 403 });
    expect(checkInputAgainstScope(team, { excludeTeamId: 8 }, '/document')).toMatchObject({ status: 403 });
  });

  it('readTeamReferences collects every team-naming key including excludeTeamId', () => {
    expect(
      readTeamReferences({ teamId: 1, transferTeamId: 2, teamReference: 'acme', excludeTeamId: 3, other: 'x' }),
    ).toEqual(['1', 'acme', '2', '3']);
    expect(readTeamReferences(undefined)).toEqual([]);
  });

  it('ORG token may only reference its own organisation, by id or url', () => {
    expect(checkInputAgainstScope(org, { organisationId: 'org_a' }, '/organisation/org_a')).toBeNull();
    expect(checkInputAgainstScope(org, { organisationReference: 'acme' }, '/organisation/acme', 'acme')).toBeNull();
    expect(checkInputAgainstScope(org, { organisationId: 'org_b' }, '/organisation/org_b')).toMatchObject({
      status: 403,
    });
    expect(checkInputAgainstScope(org, { organisationReference: 'org_b' }, '/organisation/org_b')).toMatchObject({
      status: 403,
    });
  });

  it('ORG token cannot call admin paths or create new organisations', () => {
    expect(checkInputAgainstScope(org, {}, '/admin/user/1')).toMatchObject({ status: 403 });
    expect(checkInputAgainstScope(org, { name: 'Sibling' }, '/organisation/create')).toMatchObject({ status: 403 });
  });

  it('ignores non-object input', () => {
    expect(checkInputAgainstScope(org, undefined, '/organisation/x')).toBeNull();
    expect(checkInputAgainstScope(org, 'string', '/organisation/x')).toBeNull();
  });
});

describe('extractSecondaryReferences', () => {
  it('extracts top-level and nested secondary resource references', () => {
    const refs = extractSecondaryReferences(
      {
        organisationId: 'org_a',
        memberIds: ['mem_1', 'mem_2'],
        invitationId: 'inv_1',
        groups: [{ organisationGroupId: 'grp_1' }, { organisationGroupId: 'grp_2' }],
        envelopeId: 'envelope_abc',
        documentId: 42,
        webhookId: 'wh_1',
      },
      '/organisation/{organisationId}/groups/create',
    );

    expect(refs).toEqual({
      organisationGroupIds: ['grp_1', 'grp_2'],
      teamGroupIds: [],
      organisationMemberIds: ['mem_1', 'mem_2'],
      invitationIds: ['inv_1'],
      envelopeIds: ['envelope_abc'],
      numericDocumentIds: [42],
      numericTemplateIds: [],
      fieldIds: [],
      attachmentIds: [],
      webhookIds: ['wh_1'],
    });
  });

  it('scopes groupId, ignores formValues/list templateId, and parses multipart payload & get-many ids', () => {
    expect(
      extractSecondaryReferences({ teamId: 5, memberId: 'tmem_1' }, '/team/{teamId}/member/{memberId}/delete'),
    ).toMatchObject({
      organisationMemberIds: ['tmem_1'],
    });

    expect(
      extractSecondaryReferences(
        {
          envelopeId: 'envelope_1',
          fields: [{ groupId: 'client-radio-group-1' }],
          formValues: { memberId: 'EMP-1042', documentId: '999' },
        },
        '/envelope/field/create-many',
      ),
    ).toMatchObject({
      organisationGroupIds: [],
      teamGroupIds: [],
      organisationMemberIds: [],
      numericDocumentIds: [],
      envelopeIds: ['envelope_1'],
    });

    expect(extractSecondaryReferences({ templateId: 42 }, '/document')).toMatchObject({
      numericTemplateIds: [],
    });

    expect(
      extractSecondaryReferences({ ids: { type: 'envelopeId', ids: ['envelope_b'] } }, '/envelope/get-many'),
    ).toMatchObject({
      envelopeIds: ['envelope_b'],
    });

    expect(
      extractSecondaryReferences({ payload: JSON.stringify({ envelopeId: 'envelope_c' }) }, '/envelope/use'),
    ).toMatchObject({
      envelopeIds: ['envelope_c'],
    });

    expect(
      extractSecondaryReferences({ groupId: 'org_grp_1' }, '/organisation/{organisationId}/groups/{groupId}/delete'),
    ).toMatchObject({
      organisationGroupIds: ['org_grp_1'],
    });

    expect(extractSecondaryReferences({ id: 'wh_99' }, '/organisation/{organisationId}/webhook/{id}')).toMatchObject({
      webhookIds: ['wh_99'],
    });
  });
});
