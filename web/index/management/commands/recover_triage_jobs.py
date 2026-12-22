# -*- coding: utf-8 -*-
"""显式恢复入口：检查并重提过期、未交付或可重试的 AI 分诊作业。"""
from django.core.management.base import BaseCommand

from web.ai_pipeline import recover_triage_jobs


class Command(BaseCommand):
    help = '恢复过期、未交付或可重试的 AI 分诊队列作业（仅本地显式执行）'

    def handle(self, *args, **options):
        recovered = recover_triage_jobs()
        self.stdout.write(
            'recovered %d project(s): %s' % (
                len(recovered), ','.join(str(pid) for pid in recovered)))
        return None
