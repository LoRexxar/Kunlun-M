package com.ruoyi.hijack;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.ResponseBody;
import com.ruoyi.common.core.domain.AjaxResult;
import com.ruoyi.generator.mapper.GenTableMapper;

public class HijackController
{
    @Autowired
    private GenTableMapper genTableMapper;

    @PostMapping("/hijack/createTable")
    @ResponseBody
    public AjaxResult create(String sql)
    {
        return genTableMapper.createTable(sql) == 0 ? AjaxResult.success() : AjaxResult.error();
    }
}
