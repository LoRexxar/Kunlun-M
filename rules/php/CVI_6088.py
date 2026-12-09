# -*- coding: utf-8 -*-

"""
    auto rule template
    ~~~~
    :author:    LoRexxar <LoRexxar@gmail.com>
    :homepage:  https://github.com/LoRexxar/Kunlun-M
    :license:    MIT, see LICENSE for more details.
    :copyright: Copyright (c) 2017 LoRexxar. All rights reserved
"""

from utils.api import *


class CVI_6088(SingleRuleMixin):
    """
    rule class
    """

    def __init__(self):

        self.svid = 6088
        self.language = "php"
        self.author = "KunLun-M"
        self.vulnerability = "HTML-to-PDF renderer resource injection (local file read / SSRF)"
        self.description = ("HTML→PDF 渲染器的 HTML 参数被请求源污染（CWE-200 / CWE-918）。mPDF / Dompdf / Snappy(wkhtmltopdf) "
                            "这类渲染器会解析 HTML 里的 CSS @import、url()、<img src>、嵌套 SVG <image href>，并按默认配置"
                            "解析本地文件（file://、php://filter）与远程 URL——用户 HTML 一旦到达 writeHtml/loadHtml/"
                            "generateFromHtml，攻击者就能让服务器读取任意可读文件或向任意主机发起请求（OpenEMR "
                            "CVE-2026-126429：portal/lib/doc_lib.php $_POST['content'] → PatientPortalPDFDocumentCreator"
                            "::createPdfObject 在 HTMLPurifier 之后回填未净化的 <style> 块 → $pdf->writeHtml，"
                            "@import url(\"file:///etc/passwd\") / 嵌套 SVG php://filter 读文件）。"
                            "HTMLPurifier 只净化 body 腿；style 块经 preg_match 原样回填的那条腿仍是污点。"
                            "只认带类限定名的 sink（Fix 176 纪律）：Mpdf.writeHtml / mPDF.WriteHTML / Dompdf.loadHtml / "
                            "Pdf.generateFromHtml 等，裸名不进 sink 集。")
        self.level = 7

        # 部分配置
        self.match_mode = "function-param-regex"
        self.match = r"writeHtml\s*\(|WriteHTML\s*\(|loadHtml\s*\(|loadHtmlFile\s*\(|generateFromHtml\s*\(|getOutputFromHtml\s*\("

        # 类限定名 sink 集（find_sinks 对 method_call/static_call 只做限定名匹配）。
        # mPDF 8+: Mpdf\Mpdf::writeHtml（旧版 mPDF::WriteHTML）；Dompdf: Dompdf::loadHtml / loadHtmlFile；
        # Knp Snappy: Knp\Snappy\Pdf::generateFromHtml / Image::generateFromHtml；phpwkhtmltopdf: getOutputFromHtml。
        self.vul_function = [
            "Mpdf.writeHtml", "Mpdf.WriteHTML", "mPDF.WriteHTML",
            "Dompdf.loadHtml", "Dompdf.loadHtmlFile",
            "Pdf.generateFromHtml", "Image.generateFromHtml",
            "Pdf.getOutputFromHtml",
        ]

    def main(self, regex_string, sink_args=None, context=None, **kwargs):
        """
        regex string input
        :regex_string: regex match string
        :return:
        """
        return None
