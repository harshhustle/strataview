package com.acme.accounts;

import jakarta.validation.constraints.Max;
import jakarta.ws.rs.DefaultValue;
import jakarta.ws.rs.HeaderParam;
import jakarta.ws.rs.QueryParam;

public class Paging {
    @QueryParam("page")
    @DefaultValue("0")
    private int page;
    @QueryParam("size")
    @Max(200)
    private int size;
    @HeaderParam("X-Trace")
    private String trace;
}
