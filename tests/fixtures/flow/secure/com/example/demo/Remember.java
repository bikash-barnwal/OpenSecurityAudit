package com.example.demo;

import jakarta.servlet.http.HttpServletRequest;
import java.util.ArrayList;
import java.util.List;

public class Remember {
    public void open(HttpServletRequest request, java.sql.Connection db) throws Exception {
        int id = Integer.parseInt(request.getParameter("file"));
        java.io.FileInputStream in = new java.io.FileInputStream(new java.io.File("/srv/" + id));
        List<String> args = new ArrayList<>();
        args.add("ls");
        args.add("/srv");
        new ProcessBuilder(args).start();
        java.sql.PreparedStatement st = db.prepareStatement("DELETE FROM t WHERE n = ?");
        st.setString(1, request.getParameter("name"));
    }

    public String rememberMe(jakarta.servlet.http.Cookie cookie) throws Exception {
        cookie.setSecure(true);
        long n = new java.security.SecureRandom().nextLong();
        java.security.MessageDigest md = java.security.MessageDigest.getInstance("SHA-256");
        return "rememberMe" + n + md;
    }

    public int shuffle() {
        return new java.util.Random().nextInt(6);
    }
}
