using System.Data.SqlClient;
using Microsoft.AspNetCore.Mvc;

public class HomeController : Controller
{
    [HttpGet("user")]
    public IActionResult GetUser(string id)
    {
        var cmd = new SqlCommand("SELECT * FROM users WHERE id = @id", db);
        cmd.Parameters.AddWithValue("@id", id);
        return Ok(cmd.ExecuteReader());
    }

    public IActionResult Download(string name)
    {
        return Ok(System.IO.File.ReadAllText("/srv/files/" + Path.GetFileName(name)));
    }

    public IActionResult Go(string next)
    {
        if (Url.IsLocalUrl(next)) { return Redirect(next); }
        return RedirectToAction("Index");
    }
}
