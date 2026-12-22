using System.Data.SqlClient;
using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;

public class HomeController : Controller
{
    [HttpGet("user")]
    public IActionResult GetUser(string id)
    {
        var cmd = new SqlCommand("SELECT * FROM users WHERE id = '" + id + "'", db); // expect: inj.sql
        return Ok(cmd.ExecuteReader());
    }

    public IActionResult Ping(string host)
    {
        Process.Start("cmd.exe", "/c ping " + host); // expect: inj.cmd
        return Ok();
    }

    public IActionResult Download(string name)
    {
        return Ok(System.IO.File.ReadAllText("/srv/files/" + name)); // expect: inj.path
    }

    public IActionResult Go(string next)
    {
        return Redirect(next); // expect: inj.redirect
    }

    public IActionResult Hello()
    {
        return Ok(new HtmlString("<b>" + Request.Query["name"] + "</b>")); // expect: inj.xss
    }

    public IActionResult Load()
    {
        var f = new BinaryFormatter(); // expect: inj.deser
        return Ok(f.Deserialize(Request.Body));
    }
}
