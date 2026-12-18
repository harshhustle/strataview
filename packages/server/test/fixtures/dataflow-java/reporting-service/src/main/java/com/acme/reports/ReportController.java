package com.acme.reports;

import java.util.List;
import org.springframework.web.bind.annotation.*;

@RestController
public class ReportController {
  private final ChangeRowRepository rows;

  public ReportController(ChangeRowRepository rows) {
    this.rows = rows;
  }

  @GetMapping("/reports/changes")
  public List<ChangeRow> changes() {
    return rows.findAll();
  }
}
