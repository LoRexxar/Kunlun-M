"""任务状态、人工复核与规则等级的共享业务口径。"""
from django.db.models import Q

from Kunlun_M.const import VUL_LEVEL


TASK_STATES = {
    -1: 'failed', 0: 'failed', 1: 'success',
    2: 'running', 3: 'queued', 4: 'draft',
}
TASK_STATE_LABELS = {
    'success': '成功', 'running': '运行中', 'queued': '队列中',
    'draft': '草稿', 'failed': '失败', 'unknown': '未知',
}
STATUS_FILTER_ALIASES = {
    'all': None, '': None,
    'success': ('success',), '1': ('success',),
    'running': ('running',), '2': ('running',),
    'queued': ('queued',), 'pending': ('queued',), '3': ('queued',),
    'failed': ('failed',), 'fail': ('failed',), '0': ('failed',),
    '-1': ('failed',),
    'draft': ('draft',), '4': ('draft',),
}

UNCONFIRMED_STATUSES = ('', 'pending', 'unknown')
FINAL_VERDICT_STATUSES = ('tp', 'fp')

LEVEL_LABELS = {
    'low': '低危', 'medium': '中危', 'high': '高危',
    'critical': '严重', 'info': '信息', 'unknown': '未知',
}
LEVEL_ORDER = ('严重', '高危', '中危', '低危', '信息', '未知')


def task_status_key(state):
    return TASK_STATES.get(state, 'unknown')


def task_status_label(state):
    return TASK_STATE_LABELS[task_status_key(state)]


def task_status_counts(queryset):
    """兼容原有统计键：failed 合并 -1/0，pending 表示队列中，草稿单列。"""
    return {
        'success': queryset.filter(is_finished=1).count(),
        'running': queryset.filter(is_finished=2).count(),
        'failed': queryset.filter(is_finished__in=[0, -1]).count(),
        'pending': queryset.filter(is_finished=3).count(),
        'draft': queryset.filter(is_finished=4).count(),
    }


def filter_task_status(queryset, raw_value):
    value = (raw_value or '').strip().lower()
    if value not in STATUS_FILTER_ALIASES:
        return queryset
    groups = STATUS_FILTER_ALIASES[value]
    if not groups:
        return queryset
    if groups == ('failed',):
        return queryset.filter(is_finished__in=[0, -1])
    state_map = {
        'success': [1], 'running': [2], 'queued': [3], 'draft': [4],
    }
    states = []
    for group in groups:
        states.extend(state_map.get(group, []))
    return queryset.filter(is_finished__in=states)


def unconfirmed_q(field='verification_status'):
    return (Q(**{field + '__in': UNCONFIRMED_STATUSES})
            | Q(**{field + '__isnull': True}))


def is_unconfirmed_status(status):
    return (status or '') in UNCONFIRMED_STATUSES


def rule_level_name(level):
    try:
        index = int(level)
    except (TypeError, ValueError):
        return '未知'
    if 0 <= index < len(VUL_LEVEL):
        return LEVEL_LABELS.get(VUL_LEVEL[index], '未知')
    return '未知'


def level_distribution(levels):
    distribution = {name: 0 for name in LEVEL_ORDER}
    for level in levels:
        name = rule_level_name(level)
        distribution[name] = distribution.get(name, 0) + 1
    return distribution
