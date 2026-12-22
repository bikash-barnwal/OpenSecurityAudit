import java.io.*;
import java.sql.*;
import javax.servlet.http.*;
import javax.xml.parsers.DocumentBuilderFactory;
import org.owasp.encoder.Encode;

public class App extends HttpServlet {
    Connection db;

    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {
        PreparedStatement st = db.prepareStatement("SELECT * FROM users WHERE id = ?");
        st.setString(1, request.getParameter("id"));
        st.executeQuery();
        int page = Integer.parseInt(request.getParameter("page"));
        Statement plain = db.createStatement();
        plain.executeQuery("SELECT * FROM users LIMIT 10 OFFSET " + page * 10);
        response.getWriter().println("<p>" + Encode.forHtml(request.getParameter("name")) + "</p>");
        response.sendRedirect("/home");
    }

    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        factory.newDocumentBuilder().parse(request.getInputStream());
    }
}
