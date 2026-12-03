package com.ruoyi.generator.web;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.ResponseBody;
import com.ruoyi.common.core.domain.AjaxResult;
import com.ruoyi.generator.mapper.GenArgsMapper;

public class BindFirstController
{
    @Autowired
    private GenArgsMapper genArgsMapper;

    @PostMapping("/args/bindFirst")
    @ResponseBody
    public AjaxResult bindFirst(String comment)
    {
        return genArgsMapper.updateComment(comment, "sys_user") == 0 ? AjaxResult.success() : AjaxResult.error();
    }
}
