"""Validate independent Q-FLUSH outcomes against the published verdict."""


def validate_flush_outcomes(outcomes, verdict):
    statuses = []
    for name in ('main', 'selector', 'cleanup'):
        outcome = outcomes[name]
        status = outcome['status']
        if status not in ('ok', 'environment_issue', 'contract_violation', 'not_run'):
            raise ValueError(f'{name}: unknown Q-FLUSH status')
        if not isinstance(outcome['detail'], str) or not outcome['detail'].strip():
            raise ValueError(f'{name}: missing Q-FLUSH detail or reason')
        statuses.append(status)
    if 'contract_violation' in statuses:
        expected = 'contract_violation'
    elif any(status != 'ok' for status in statuses):
        expected = 'inconclusive'
    else:
        expected = 'assumption_holds'
    if verdict != expected:
        raise ValueError(f'Q-FLUSH verdict {verdict!r} contradicts outcomes: expected {expected}')
