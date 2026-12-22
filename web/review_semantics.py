# -*- coding: utf-8 -*-
"""人工复核状态语义唯一来源：定案状态、判例证据与待核标记。"""

FINAL_STATES = ('fp', 'tp')
EVIDENCE_LABELS = {
    'fp': '误报 FP',
    'tp': '真实漏洞 TP',
}


def normalized_status(status):
    return (status or '').strip().lower()


def is_final_status(status):
    """只有人工已定案的 fp/tp 才算最终状态。"""
    return normalized_status(status) in FINAL_STATES


def is_human_evidence(status):
    """只有明确为 fp/tp 的记录可作为人工判例；未知/待定/过期/历史状态均不可。"""
    return normalized_status(status) in EVIDENCE_LABELS


def evidence_label(status):
    return EVIDENCE_LABELS.get(normalized_status(status))


def unconfirm_for_status(status):
    """最终定案状态不再待核；其余未定案/撤销状态保持待核语义。"""
    return not is_final_status(status)
