# -*- coding: utf-8 -*-

"""
    file
    ~~~~~~

    readfile by open/read for windows

    :author:    LoRexxar
    :homepage:  https://github.com/LoRexxar/Kunlun-M
    :license:   MIT, see LICENSE for more details.
    :copyright: Copyright (c) 2017 Feei. All rights reserved
"""

import re
import os
import time
import json
import codecs
import zipfile
import traceback
import jsbeautifier
from utils.log import logger
from Kunlun_M.const import ext_dict, default_black_list, IGNORE_LIST
from Kunlun_M.settings import IGNORE_PATH

try:
    from urllib import quote
except ImportError:
    from urllib.parse import quote


from tools.languages import _CODE_EXT_MAP, language_key

ext_dict = {**ext_dict, **_CODE_EXT_MAP}
ext_list = []
for e in ext_dict:
    ext_list += ext_dict[e]


def file_list_parse(filelist, language=None):
    result = []
    self_ext_list = ext_list

    if not filelist:
        return result

    if isinstance(language, str):
        language = language_key(language)
    if language is not None and language in ext_dict:
        self_ext_list = ext_dict[language]

    for file in filelist:
        # * for base
        if file[0].lower() in self_ext_list or '*' in self_ext_list:
            # if file[0] in ['.crx'] and language == "javascript":
            #     for filepath in file[1]['list']:
            #         result.extend(ast_object.get_child_files(filepath))
            # else:
            result.extend(file[1]['list'])

    return result


def un_zip(target_path):
    """
    解压缩目标压缩包
    实现新需求，解压缩后相应的js文件做代码格式化
    :return:
    """

    logger.info("[Pre][Unzip] Upzip file {}...".format(target_path))

    if not os.path.isfile(target_path):
        logger.warn("[Pre][Unzip] Target file {} is't exist...pass".format(target_path))
        return False

    target_file_path = target_path + "_files/"
    abs_target = os.path.abspath(target_file_path)

    if os.path.isdir(target_file_path):
        logger.debug("[Pre][Unzip] Target files {} is exist...continue".format(target_file_path))
        return target_file_path
    else:
        os.makedirs(target_file_path, exist_ok=True)

    # 安全解压：逐个检查解压路径，防止 ZIP 路径遍历攻击（如 ../../etc/passwd）
    with zipfile.ZipFile(target_path) as zip_file:
        for info in zip_file.infolist():
            name = info.filename
            if not name:
                continue
            if name.endswith("/") or name.endswith("\\"):
                # 自动创建目录结构
                dir_path = os.path.abspath(os.path.join(abs_target, name))
                if dir_path.startswith(abs_target + os.sep) or dir_path == abs_target:
                    if not os.path.isdir(dir_path):
                        os.makedirs(dir_path, exist_ok=True)
                continue

            joined = os.path.abspath(os.path.join(abs_target, name))
            if not (joined == abs_target or joined.startswith(abs_target + os.sep)):
                logger.warning("[Pre][Unzip] 跳过不安全路径: {}".format(name))
                continue

            parent = os.path.dirname(joined)
            if not os.path.isdir(parent):
                os.makedirs(parent, exist_ok=True)

            with zip_file.open(info) as src, open(joined, "wb") as dst:
                while True:
                    chunk = src.read(1024 * 1024)
                    if not chunk:
                        break
                    dst.write(chunk)

            # 对其中部分文件中为js的时候，将js代码格式化便于阅读
            if name.endswith(".js"):
                try:
                    with codecs.open(joined, 'r+', encoding='utf-8', errors='ignore') as f:
                        file_content = f.read()

                    opts = jsbeautifier.default_options()
                    opts.indent_size = 2

                    with codecs.open(joined, 'w+', encoding='utf-8', errors='ignore') as new_file:
                        new_file.write(jsbeautifier.beautify(file_content, opts))
                except Exception as e:
                    logger.warning("[Pre][Unzip] JS格式化失败 {}: {}".format(joined, str(e)))

    return target_file_path


def get_manifest_from_crt(file_path):
    """
    从chrome插件种获取manifest.json 文件内容
    :param file_path:
    :return:
    """
    target_files_path = un_zip(file_path)

    # 分析manifest.json
    manifest_path = os.path.join(target_files_path, "manifest.json")
    manifest = ""

    if os.path.isfile(manifest_path):
        fi = codecs.open(manifest_path, "r", encoding='utf-8', errors='ignore')
        manifest_content = fi.read()
        fi.close()

        try:
            manifest = json.loads(manifest_content)

        except json.decoder.JSONDecodeError:
            logger.warning(
                "[Pretreatment][Chrome Ext] File {} parse error...".format(target_files_path))
            return ""

    return manifest


# Fix 43l: file-line cache (see get_line)
_LINE_CACHE: dict[str, list[str]] = {}


def get_line(file_path, line_rule):
    """
    搜索指定文件的指定行到指定行的内容
    :param file_path: 指定文件
    :param line_rule: 指定行规则（支持 "1,14" 或 "15p" 或 "1,14p" 格式）
    :return:
    """
    # 兼容 "1,14p" 和 "15p" 格式，剥离 p 后缀
    line_rule = line_rule.rstrip('p')
    parts = line_rule.split(',')
    s_line = int(parts[0])
    e_line = int(parts[1]) if len(parts) > 1 else s_line
    result = []

    # Fix 43l: cache file lines — taint display calls get_line per sink
    # result and re-reads the WHOLE file with codecs.readline each time
    # (20M readline calls per scan).  Read once per file, serve from cache.
    cached = _LINE_CACHE.get(file_path)
    if cached is None:
        with codecs.open(file_path, "r", encoding='utf-8', errors='ignore') as f:
            cached = f.readlines()
        _LINE_CACHE[file_path] = cached
    return cached[s_line - 1:e_line] if s_line <= len(cached) else []


def file_grep(file_path, rule_reg):
    """
    获取指定文件匹配的行    
    :param file_path: 
    :param rule_reg: 
    :return: 
    """
    result = []

    if os.path.isfile(file_path):
        # with open(file_path) as file:
        file = codecs.open(file_path, "r", encoding='utf-8', errors='ignore')
        line_number = 0
        for line in file:
            line_number += 1
            if re.search(rule_reg, line, re.I):
                result.append((file_path, str(line_number), line))

        return result
    else:
        logger.warning("[FILE_GREP] Try to open a undefined file")
        return result


def check_filepath(target, filepath):
    os.chdir(os.path.dirname(os.path.dirname(__file__)))

    if os.path.isfile(os.path.join(target, filepath)):
        return os.path.join(target, filepath)
    elif os.path.isfile(filepath):
        return filepath
    elif os.path.isfile(target):
        return target
    else:
        return False


def load_kunlunmignore():
    """
    加载.kunlunmignore文件
    :return:
    """
    global IGNORE_LIST

    if not os.path.exists(IGNORE_PATH):
        return False

    ignore_file = codecs.open(IGNORE_PATH, "r", encoding='utf-8', errors='ignore')

    for line in ignore_file:

        line = line.strip()

        if line.startswith('#') or len(line) < 1:
            continue

        regex_rule = re.escape(line)

        regex_rule = regex_rule.replace(r'\*', r'\w+')
        regex_rule = regex_rule.replace('/', r'[/\\]')

        # if regex_rule.startswith('!'):
        #     regex_rule = "[^({})]".format(regex_rule[1:])

        logger.debug('[INIT][IGNORE] New ignore regex {}'.format(regex_rule))
        IGNORE_LIST.append(regex_rule)

    return True


def check_kunlunignore(filename):

    is_not_ignore = True

    for ignore_reg in IGNORE_LIST:

        # ignore_reg_obj = re.match(ignore_reg, filename, re.I)

        if re.search(ignore_reg, filename, re.I):
            logger.debug('[INIT][IGNORE] File {} filter by {}'.format(filename, ignore_reg))
            return False

    return True


class FileParseAll:
    def __init__(self, filelist, target, language='php'):
        self.filelist = filelist
        self.t_filelist = file_list_parse(filelist, language)
        self.target = target
        self.language = language

    def check_comment(self, content):
        backstr = ""

        if self.language in ['php', 'javascript', 'go']:

            lastchar = ""
            isinlinecomment = False
            isduolinecomment = False

            for char in content:
                if char == '/' and lastchar == '/':
                    backstr = backstr[:-1]
                    isinlinecomment = True
                    lastchar = ""
                    continue

                if isinlinecomment:
                    if char == '\n':
                        isinlinecomment = False
                        lastchar = ''
                        backstr += '\n'
                    else:
                        lastchar = char
                    continue

                if char == '\n':
                    backstr += '\n'
                    continue

                # 多行注释
                if char == '*' and lastchar == '/':
                    isduolinecomment = True
                    backstr = backstr[:-1]
                    lastchar = ""
                    continue

                if isduolinecomment:

                    if char == '/' and lastchar == '*':
                        isduolinecomment = False
                        lastchar = ""
                        continue

                    lastchar = char
                    continue

                lastchar = char
                backstr += char

            return backstr

        else:
            return content

    def grep(self, reg):
        """
        遍历目标filelist，匹配文件内容
        :param reg: 内容匹配正则
        :return: 
        """
        result = []

        for ffile in self.t_filelist:
            filepath = check_filepath(self.target, ffile)

            if not filepath:
                continue

            file = codecs.open(filepath, "r", encoding='utf-8', errors='ignore')
            line_number = 1
            i = 0
            content = ""

            # 逐行匹配问题比较大，先测试为每5行匹配一次
            for line in file:
                i += 1
                line_number += 1
                content += line

                if i < 10:
                    continue

                content = self.check_comment(content)

                i = 0
                # print line, line_number
                if re.search(reg, content, re.I):

                    # 使用 match 对象的 start() 位置计算行号，避免 split(data) 在多个相同匹配时返回错误行号
                    p = re.compile(reg)
                    matchs = p.finditer(content)

                    for m in matchs:

                        data = m.group(0).strip()
                        LRnumber = content[:m.start()].count('\n') + m.group(0).count('\n')
                        match_numer = line_number - 10 + LRnumber

                        result.append((filepath, str(match_numer), data))

                content = ""

            content = self.check_comment(content)

            # 如果退出循环的时候没有清零，则还要检查一次
            if i > 0:
                if re.search(reg, content, re.I):
                    p = re.compile(reg)
                    matchs = p.finditer(content)

                    for m in matchs:
                        data = m.group(0).strip()
                        LRnumber = content[:m.start()].count('\n') + m.group(0).count('\n')
                        match_numer = line_number - i + LRnumber

                        result.append((filepath, str(match_numer), data))

        return result

    def multi_grep(self, reg):
        """
        多行匹配，对全文做匹配
        :param reg: 
        :return: list of (filepath, line_number_str, matched_text)
        """
        result = []

        for ffile in self.t_filelist:
            filepath = check_filepath(self.target, ffile)

            if not filepath:
                continue

            with codecs.open(filepath, "r", encoding='utf-8', errors='ignore') as file:
                full_text = file.read()

            line_number = 0
            search_pos = 0
            compiled = re.compile(reg, re.I)

            while True:
                m = compiled.search(full_text, search_pos)
                if not m:
                    break
                # 行号 = 匹配位置之前的换行数 + 1（1-indexed）
                line_number = full_text[:m.start()].count('\n') + 1
                result.append((filepath, str(line_number), m.group()))
                search_pos = m.end()

        return result
    
    def multi_grep_content(self, reg, content):
        content_tmp = content
        result = []
        global_offset = 0
        while 1:
            r_con_obj = re.search(reg, content_tmp, re.I)
            if r_con_obj:
                start_pos = r_con_obj.regs[0][0]
                # 使用全局偏移量计算正确的行号
                line_number = len(content[:global_offset + start_pos].split('\n'))
                result.append([str(line_number), r_con_obj.group(0)])

                global_offset += r_con_obj.regs[0][1]
                content_tmp = content_tmp[r_con_obj.regs[0][1]:]
            else:
                break
        return result

    def multi_grep_name(self, matchs, unmatchs, matchs_name, black_list):
        """
        匹配变量/函数名
        :param matchs: 全中则为漏洞
        :param unmatchs: 中一个则忽略漏洞
        :param matchs_name: 匹配变量名或函数名或其他名称
        :param black_list: 黑名单，根据reg中选择的组，过滤整个匹配结果或只过滤匹配的name
        :return: 返回匹配结果的list
        """
        result = []

        for ffile in self.t_filelist:
            filepath = check_filepath(self.target, ffile)

            if not filepath:
                continue

            file = codecs.open(filepath, "r", encoding='utf-8', errors='ignore')
            content = file.read()
            file.close()
            
            # 变量名
            name = []
            re_result_list = re.findall(matchs_name,content)

            for re_result in re_result_list:
                re_flag = True
                # 正确使用，即reg = '(function aloha (_to) aloha)'，re_result形如 ("function balanceOf(address owner);","_to")
                if len(re_result) == 2:# ['owner','function xxx(address owner)']
                    # 优先取 group(1)（变量名），若为空则取 group(0)
                    # 兼容双分支正则：Servlet 模式 ('name','') / 注解模式 ('','name')
                    var_name = re_result[1] if re_result[1] else re_result[0]
                    for black in black_list:
                        if black in re_result[0] or black in re_result[1]:
                            re_flag = False
                            logger.debug('[DEBUG] [GREP_NAME_BLACK_LIST] match varname {0} in black list {1}'.format(re_result[0], black))
                    if re_flag:
                        name.append(var_name)
                        logger.debug('[DEBUG] [GREP_NAME_WITH_GROUP(0)_BLACK_CHECK] success match varname:{0}'.format(var_name))
                elif len(re_result) == 1: # ['owner']
                    for black in black_list:
                        if black in re_result[0]:
                            re_flag = False
                            logger.debug('[DEBUG] [GREP_NAME_BLACK_LIST] match varname {0} in black list {1}'.format(re_result[0], black))
                    if re_flag:
                        name.append(re_result[0])
                        logger.debug('[DEBUG] [GREP_NAME_SINGLE_VARNAME] success match varname:{0}'.format(re_result[0]))
                elif isinstance(re_result,str): #字符串'owner'
                    for black in black_list:
                        if black in re_result:
                            re_flag = False
                            logger.debug('[DEBUG] [GREP_NAME_BLACK_LIST] match varname {0} in black list {1}'.format(re_result, black))
                    if re_flag:
                        name.append(re_result)
                        logger.debug('[DEBUG] [GREP_NAME_STR] success match varname:{0}'.format(re_result))
                else:
                    name.append(re_result)
                    logger.warning('[WARING] [GREP_NAME_ERROR] match unknown-type varname {0}'.format(re_result))

            name = list(set(name))
            for n in name:
                if len(n) >= 32:
                    name.remove(n)

            for n in name:
                n_str = n
                if not isinstance(n_str, str):
                    if isinstance(n_str, tuple) and len(n_str) > 0 and isinstance(n_str[-1], str):
                        n_str = n_str[-1]
                    else:
                        n_str = str(n_str)
                matchs_tmp = [match.replace("=padding=", n_str) for match in matchs]
                unmatchs_tmp = [unmatch.replace("=padding=", n_str) for unmatch in unmatchs]
                
                re_flag = True
                line_number = 0

                # 只要一次成功，则不是漏洞
                for unmatch in unmatchs_tmp:
                    result_tmp = self.multi_grep_content(unmatch, content)
                    if result_tmp is not None and result_tmp != []:
                        re_flag = False
                        logger.debug('[DEBUG] [UNMATCH_REGEX_RETURN_REGEX] unmatch grep:{0} by rule {1}'.format(n, unmatch))
                        continue

                if re_flag:
                    # 例如CVI2100中，没有match，只要不含unmatch即为漏洞的，没有行数
                    if matchs_tmp == []:
                        result.append(tuple([filepath, str(line_number), 'name:<'+n_str+'>']))
                        logger.debug('[DEBUG] [MATCH_REGEX_RETURN_REGEX] success match:{0} in line {1}'.format(n_str, str(line_number)))
                        continue

                    # 正常的match，但条件为或
                    for match in matchs_tmp:
                        result_list_tmp = self.multi_grep_content(match, content)

                        if result_list_tmp is not None and result_list_tmp != []:
                            for result_tmp in result_list_tmp:
                                result.append(tuple([filepath, str(line_number), 'name:<'+result_tmp[0]+'>, point:<'+result_tmp[1]+'>']))
                                logger.debug('[DEBUG] [MATCH_REGEX_RETURN_REGEX] success match:{0} in line {1}'.format(n_str, str(line_number)))
                        else:
                            re_flag = False

        return result

    def special_crx_keyword_match(self, keyword, match, unmatch):
        """
        针对crx的特殊匹配
        :param keyword: 
        :param match: 
        :param unmatch: 
        :return: 
        """
        result = []

        for ffile in self.t_filelist:
            ffile_path = check_filepath(self.target, ffile)

            if not ffile_path:
                continue

            manifest = get_manifest_from_crt(ffile_path)

            if not manifest:
                continue

            keywords = keyword.split('.')
            value_list = self.keyword_object_parse(keywords, manifest)

            # 逐个检查匹配
            for value in value_list:
                flag = False

                # if not value:
                #     result.append((ffile_path, str(0), "{} = {}".format(keyword, "None")))
                #     continue

                for m in match:

                    if not value:
                        if not m:
                            # check None
                            result.append((ffile_path, str(0), "{} = {}".format(keyword, "None")))
                        continue

                    r_con_obj = re.search(m, value, re.I)

                    if r_con_obj:
                        flag = True
                        break

                for um in unmatch:
                    r_con_obj2 = re.search(um, value, re.I)

                    if r_con_obj2:
                        flag = False
                        break

                if flag:
                    result.append((ffile_path, str(0), "{} = {}".format(keyword, r_con_obj.group(0))))

        return result

    def keyword_object_parse(self, keywords, object, index=0):
        tmp_manifest = object
        value_list = []

        for key in keywords[index:]:

            if index+1 == len(keywords):

                if key not in tmp_manifest:
                    value_list.extend([None])
                    break

                value_list.extend([str(tmp_manifest[key])])
                break

            if key != "*":
                if key in tmp_manifest:
                    tmp_manifest = tmp_manifest[key]
                    index += 1
                else:
                    value_list.extend([None])
                    logger.warning("[REGEX][FILE] Special keyword {} Not found in object {}".format(key, object))
                    break
            else:
                for i in tmp_manifest:
                    value_list.extend(self.keyword_object_parse(keywords=keywords, object=i, index=index+1))

                break

        return value_list

    def find_keyword_file_or_path(self, keywords):
        # 寻找敏感文件或者目录
        result = []

        for ffile in self.t_filelist:
            filepath = check_filepath(self.target, ffile)

            for key in keywords:
                keypath = os.path.normpath(key)
                originpath = os.path.normpath(ffile)

                r_con_obj = re.search(re.escape(keypath), originpath, re.I)
                if r_con_obj:

                    # 加入文件内容检查
                    if os.path.getsize(filepath) > 10:
                        result.append((filepath, str(0), key))

        return result


class Directory(object):
    def __init__(self, absolute_path, black_path_list=None, lans=None):
        black_path_list = black_path_list or []
        self.file_sum = 0
        self.type_nums = {}
        self.result = {}
        self.file = []

        self.absolute_path = os.path.abspath(absolute_path)
        self.black_path_list = list(default_black_list)
        self.black_path_list.extend(black_path_list)

        self.ext_list = []

        if isinstance(lans, str):
            lans = [lans]

        if lans:
            for lan in lans:
                if lan in ext_dict:
                    self.ext_list.extend(ext_dict[lan])

        else:
            for lan in ext_dict:
                self.ext_list.extend(ext_dict[lan])

    """
    :return {'.php': {'count': 2, 'list': ['/path/a.php', '/path/b.php']}}, file_sum, time_consume
    """

    def collect_files(self):
        t1 = time.time()
        self.files(self.absolute_path)
        self.result['no_extension'] = {'count': 0, 'list': []}
        for extension, values in sorted(self.type_nums.items(), key=lambda item: item[0]):
            extension = extension.strip()
            if extension:
                self.result[extension] = {'count': len(values), 'list': []}
            # .php : 123
            logger.debug('[PICKUP] [EXTENSION-COUNT] {0} : {1}'.format(extension, len(values)))
            for f in sorted(self.file):
                filename = f.split("/")[-1].split("\\")[-1]
                es = filename.split(os.extsep)
                if len(es) >= 2:
                    # Exists Extension
                    # os.extsep + es[len(es) - 1]
                    if f.lower().endswith(extension) and extension:
                        self.result[extension]['list'].append(f)
                else:
                    # Didn't have extension
                    if not extension:
                        self.result['no_extension']['count'] = int(self.result['no_extension']['count']) + 1
                        self.result['no_extension']['list'].append(f)
        if self.result['no_extension']['count'] == 0:
            del self.result['no_extension']
        t2 = time.time()
        self.result = sorted(self.result.items(), key=lambda t: t[0])
        return self.result, self.file_sum, t2 - t1

    def files(self, absolute_path, level=1):
        if level == 1:
            logger.debug('[PICKUP] ' + absolute_path)
        try:
            if os.path.isfile(absolute_path):
                self.file_info(absolute_path, os.path.basename(absolute_path))
            else:
                for filename in os.listdir(absolute_path):
                    directory = os.path.join(absolute_path, filename)

                    # check black path list
                    is_black = False
                    if self.black_path_list:
                        # 按路径分隔符拆分，逐组件精确匹配（避免子串误匹配如 'docs' in 'htdocs'）
                        dir_parts = directory.replace('\\', '/').rstrip('/').split('/')
                        # Fix 201c (CVE-2026-133677 Apache OFBiz): src/main/* 子树是
                        # 包命名空间，不是常规目录。Maven/Gradle 布局里 src/main/
                        # 之下按构建约定只有生产源码（和它的包目录）——OFBiz 的
                        # org.apache.ofbiz.content.output / *.thirdparty.* /
                        # *.test.* 包在这里撞上通用黑名单名（output/thirdparty/
                        # test），整棵子树被当垃圾目录跳过：CVE-2026-133677 的
                        # GT 服务方法 OutputServices.sendPrintFromScreen 从未进
                        # 图，链在收集层就断了。src/main 之下通用目录名不再适用；
                        # 通配符文件模式（*.pyc 等）照常生效；src/test/ 等常规
                        # 测试树不含 src/main，仍照常过滤。
                        _pkg_namespace = False
                        for _i in range(len(dir_parts) - 1):
                            if dir_parts[_i] == 'src' and dir_parts[_i + 1] == 'main':
                                _pkg_namespace = True
                                break
                        for black_path in self.black_path_list:
                            if _pkg_namespace and not black_path.startswith('*'):
                                # generic dir names don't apply inside src/main/*
                                continue
                            # 精确匹配目录名或文件名（避免误匹配如 test_controller.php）
                            if black_path == filename or black_path in dir_parts:
                                is_black = True
                                break
                            # 也支持通配符模式（如 *.pyc）
                            if black_path.startswith('*') and filename.endswith(black_path[1:]):
                                is_black = True
                                break
                    if is_black:
                        continue

                    if not check_kunlunignore(directory):
                        continue

                    # Directory Structure
                    logger.debug('[PICKUP] [FILES] ' + '|  ' * (level - 1) + '|--' + filename)
                    if os.path.isdir(directory):
                        if (filename.lower().endswith(('.jar_decompiled', '.class_decompiled'))
                                and os.path.isfile(directory[:-len('_decompiled')])):
                            continue
                        self.files(directory, level + 1)
                    if os.path.isfile(directory):
                        self.file_info(directory, filename)
        except OSError as e:
            logger.error("[PICKUP] {}".format(traceback.format_exc()))
            logger.error('[PICKUP] {msg}'.format(msg=e))
            exit()

    def file_info(self, path, filename):
        # Statistic File Type Count
        _, file_extension = os.path.splitext(path)

        # 当设定了lan时加入检查
        # if file_extension.lower() in self.ext_list:

        self.type_nums.setdefault(file_extension.lower(), []).append(filename)

        root = os.path.dirname(self.absolute_path) if os.path.isfile(self.absolute_path) else self.absolute_path
        path = os.path.relpath(path, root)
        self.file.append(path)
        self.file_sum += 1


class File(object):
    def __init__(self, file_path):
        self.file_path = file_path

    def read_file(self):
        """
        读取文件内容
        :return:
        """
        file = codecs.open(self.file_path, "r", encoding='utf-8', errors='ignore')
        f = file.read()
        return f

    def lines(self, line_rule):
        """
        获取指定行内容
        :param line_rule:
        :return:
        """
        result = get_line(self.file_path, line_rule)
        result = "\n".join(result)

        if len(result):
            try:
                content = result.decode('utf-8')
            except AttributeError as e:
                content = result
            if content == '':
                content = False
        else:
            content = False
        return content
