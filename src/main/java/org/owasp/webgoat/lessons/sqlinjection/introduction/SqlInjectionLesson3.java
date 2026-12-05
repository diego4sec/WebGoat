/*
 * SPDX-FileCopyrightText: Copyright © 2014 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.sqlinjection.introduction;

import static java.sql.ResultSet.CONCUR_READ_ONLY;
import static java.sql.ResultSet.TYPE_SCROLL_INSENSITIVE;
import static org.owasp.webgoat.container.assignments.AttackResultBuilder.failed;
import static org.owasp.webgoat.container.assignments.AttackResultBuilder.success;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import org.owasp.webgoat.container.LessonDataSource;
import org.owasp.webgoat.container.assignments.AssignmentEndpoint;
import org.owasp.webgoat.container.assignments.AssignmentHints;
import org.owasp.webgoat.container.assignments.AttackResult;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseBody;
import org.springframework.web.bind.annotation.RestController;

@RestController
@AssignmentHints(value = {"SqlStringInjectionHint3-1", "SqlStringInjectionHint3-2"})
public class SqlInjectionLesson3 implements AssignmentEndpoint {

  private final LessonDataSource dataSource;

  public SqlInjectionLesson3(LessonDataSource dataSource) {
    this.dataSource = dataSource;
  }

  @PostMapping("/SqlInjection/attack3")
  @ResponseBody
  public AttackResult completed(@RequestParam String query) {
    return injectableQuery(query);
  }

  protected AttackResult injectableQuery(String query) {
    try (Connection connection = dataSource.getConnection()) {
      try (Statement statement =
          connection.createStatement(TYPE_SCROLL_INSENSITIVE, CONCUR_READ_ONLY)) {
        Statement checkStatement =
            connection.createStatement(TYPE_SCROLL_INSENSITIVE, CONCUR_READ_ONLY);
        // Validate query against allowlist before execution
        if (!isValidLessonQuery(query)) {
          return failed(this).output("Invalid query format for this lesson").build();
        }
        statement.executeUpdate(query);
        ResultSet results =
            checkStatement.executeQuery("SELECT * FROM employees WHERE last_name='Barnett';");
        StringBuilder output = new StringBuilder();
        // user completes lesson if the department of Tobi Barnett now is 'Sales'
        results.first();
        if (results.getString("department").equals("Sales")) {
          output.append("<span class='feedback-positive'>" + query + "</span>");
          output.append(SqlInjectionLesson8.generateTable(results));
          return success(this).output(output.toString()).build();
        } else {
          return failed(this).output(output.toString()).build();
        }

      } catch (SQLException sqle) {
        return failed(this).output(sqle.getMessage()).build();
      }
    } catch (Exception e) {
      return failed(this).output(this.getClass().getName() + " : " + e.getMessage()).build();
    }
  }

  private boolean isValidLessonQuery(String query) {
    if (query == null || query.trim().isEmpty()) {
      return false;
    }
    
    String normalizedQuery = query.trim().toUpperCase();
    
    // Must be an UPDATE statement targeting employees table
    if (!normalizedQuery.matches("^UPDATE\\s+EMPLOYEES\\s+SET\\s+DEPARTMENT\\s*=\\s*'[^']*'\\s+WHERE\\s+.*")) {
      return false;
    }
    
    // Reject dangerous keywords and patterns
    String[] dangerousKeywords = {"DROP", "DELETE", "INSERT", "UNION", "--", "/*", "*/"};
    for (String keyword : dangerousKeywords) {
      if (normalizedQuery.contains(keyword)) {
        return false;
      }
    }
    
    // Reject multiple statements (semicolon not at the end)
    int semicolonIndex = query.indexOf(';');
    if (semicolonIndex != -1 && semicolonIndex < query.trim().length() - 1) {
      return false;
    }
    
    // Ensure only employees table is referenced
    String queryWithoutEmployees = normalizedQuery.replaceFirst("EMPLOYEES", "");
    if (queryWithoutEmployees.matches(".*\\b(FROM|JOIN|INTO|TABLE)\\s+\\w+.*")) {
      return false;
    }
    
    return true;
  }
}
