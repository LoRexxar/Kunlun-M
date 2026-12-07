package com.ruoyi.hijack;

import com.ruoyi.generator.mapper.GenTableMapper;

public class HijackService
{
    private GenTableMapper genTableMapper;

    public boolean create(String sql)
    {
        return genTableMapper.createTable(sql) == 0;
    }
}
