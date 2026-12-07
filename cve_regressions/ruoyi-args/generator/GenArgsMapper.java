package com.ruoyi.generator.mapper;

import org.apache.ibatis.annotations.Param;

public interface GenArgsMapper
{
    public int updateComment(@Param("comment") String comment, @Param("tableName") String tableName);
}
