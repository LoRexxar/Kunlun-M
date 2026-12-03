package com.ruoyi.hijack;

import java.io.InputStream;

public class ExcelLikeUtil
{
    public static Object importExcel(String sheetName, InputStream is, int titleNum) throws Exception
    {
        Object wb = WorkbookFactory.create(is);
        return wb;
    }
}
