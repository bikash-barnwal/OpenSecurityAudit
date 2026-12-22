import java.io.*;
import java.net.URL;
import java.sql.*;
import javax.naming.directory.DirContext;
import javax.servlet.http.*;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.xpath.XPath;

public class App extends HttpServlet {
    Connection db;
    DirContext ldap;
    XPath xpath;

    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String id = request.getParameter("id");
        Statement st = db.createStatement();
        ResultSet rs = st.executeQuery("SELECT * FROM users WHERE id=" + id); // expect: inj.sql
        Runtime.getRuntime().exec("ping " + request.getParameter("host")); // expect: inj.cmd
        String name = request.getParameter("name");
        File f = new File("/srv/files/" + name); // expect: inj.path
        new URL(request.getParameter("url")).openStream(); // expect: inj.ssrf
        response.getWriter().println("<p>" + name + "</p>"); // expect: inj.xss
        response.sendRedirect(request.getParameter("next")); // expect: inj.redirect
        ldap.search("ou=people", "(uid=" + name + ")", null); // expect: inj.ldap
        xpath.evaluate("//user[@name='" + name + "']", null); // expect: inj.xpath
    }

    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws Exception {
        Object o = new ObjectInputStream(request.getInputStream()).readObject(); // expect: inj.deser
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance(); // expect: inj.xxe
        factory.newDocumentBuilder().parse(request.getInputStream());
    }
}
