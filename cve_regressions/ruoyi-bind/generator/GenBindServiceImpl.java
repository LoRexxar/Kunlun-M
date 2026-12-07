package com.ruoyi.generator.service.impl;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import com.ruoyi.generator.mapper.GenTableMapper;
import com.ruoyi.generator.service.IGenBindService;

@Service
public class GenBindServiceImpl implements IGenBindService
{
    @Autowired
    private GenTableMapper genTableMapper;

    @Override
    public boolean createTable(String sql)
    {
        return genTableMapper.createTable(sql) == 0;
    }
}
