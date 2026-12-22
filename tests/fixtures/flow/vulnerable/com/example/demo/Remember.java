package com.example.demo;

import jakarta.servlet.http.HttpServletRequest;
import java.util.ArrayList;
import java.util.List;

/** Class names are written in full here, and the folder is called demo, as in most Spring starter projects. */
public class Remember {
    public void open(HttpServletRequest request, java.sql.Connection db) throws Exception {
        String name = request.getParameter("file");
        java.io.FileInputStream in = new java.io.FileInputStream(new java.io.File("/srv/" + name)); // expect: inj.path
        List<String> args = new ArrayList<>();
        args.add("ls");
        args.add(name);
        new ProcessBuilder(args).start(); // expect: inj.cmd
        java.sql.Statement st = db.createStatement();
        st.execute("DELETE FROM t WHERE n='" + name + "'"); // expect: inj.sql
    }

    public String rememberMe(jakarta.servlet.http.Cookie cookie) throws Exception {
        cookie.setSecure(false); // expect: auth.cookie-secure
        long n = new java.util.Random().nextLong(); // expect: auth.weak-random
        java.security.MessageDigest md = java.security.MessageDigest.getInstance("SHA1"); // expect: crypto.weak-hash
        return "rememberMe" + n + md;
    }
}
