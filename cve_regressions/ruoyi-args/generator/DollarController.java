package com.ruoyi.generator.web;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.ResponseBody;
import com.ruoyi.common.core.domain.AjaxResult;
import com.ruoyi.generator.mapper.GenArgsMapper;

public class DollarController
{
    @Autowired
    private GenArgsMapper genArgsMapper;

    @PostMapping("/args/dollar")
    @ResponseBody
    public AjaxResult dollar(String tableName)
    {
        return genArgsMapper.updateComment("n", tableName) == 0 ? AjaxResult.success() : AjaxResult.error();
    }
}
